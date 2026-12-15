"""Offline disposable-fixture tests for scripts/cutover_check.py and docs/cutover.md."""

from __future__ import annotations

import hashlib
import json
import os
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
ANVIL_RS_BIN = REPO_ROOT / "target" / "debug" / ("anvil-rs.exe" if os.name == "nt" else "anvil-rs")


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
    conn = sqlite3.connect(str(db_path))
    try:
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
    finally:
        conn.close()


def run_cutover(args: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    """Run `scripts/cutover_check.py` in a subprocess and capture `(code, stdout, stderr)`."""
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


class CutoverCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        # Ensure any read-only fixture directories are writable before cleanup.
        for dirpath, _dirnames, filenames in os.walk(self.tmp):
            try:
                os.chmod(dirpath, 0o755)
            except OSError:
                pass
            for fname in filenames:
                try:
                    os.chmod(Path(dirpath) / fname, 0o644)
                except OSError:
                    pass
        self._tmp.cleanup()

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
        tracker = self._make_fake_tracker(
            [
                # T005 is done in OTHER-PRD, but unfinished in target PRD `v0.5-plan-fidelity`!
                {"task_id": "other-prd:T005", "prd_id": "PRD-other-prd", "status": "done"},
                {
                    "task_id": "v0.5-plan-fidelity:T005",
                    "prd_id": "PRD-v0.5-plan-fidelity",
                    "status": "in_progress",
                },
                {
                    "task_id": "v0.5-plan-fidelity:T008",
                    "prd_id": "PRD-v0.5-plan-fidelity",
                    "status": "done",
                },
            ]
        )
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
        code, out, _err = run_cutover(
            [
                "--gaps",
                str(checklist),
                "--tracker-cmd",
                f"{sys.executable} {tracker}",
                "--cargo-cmd",
                f"{sys.executable} {cargo}",
                "--repo-root",
                str(self.tmp),
                "--json",
            ]
        )
        self.assertNotEqual(code, 0)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        reasons = "\n".join(e["reason"] for e in payload["errors"])
        self.assertIn("OPEN-1", reasons)
        self.assertIn("UNFIN-1", reasons)
        self.assertIn("BARE-1", reasons)
        self.assertIn("PLAN-1", reasons)
        self.assertIn("gap_plan_1_", reasons)
        self.assertIn("CHK-2", reasons)
        self.assertEqual(snapshot_tree(self.tmp), before, "gaps mode must not mutate any files")

    def test_gaps_rejects_zero_gap_tests_and_accepts_clean_register(self) -> None:
        tracker = self._make_fake_tracker(
            [
                {
                    "task_id": "v0.5-plan-fidelity:T005",
                    "prd_id": "PRD-v0.5-plan-fidelity",
                    "status": "done",
                }
            ]
        )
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
        code_empty, out_empty, _ = run_cutover(
            [
                "--gaps",
                str(checklist),
                "--tracker-cmd",
                f"{sys.executable} {tracker}",
                "--cargo-cmd",
                f"{sys.executable} {cargo_empty}",
                "--repo-root",
                str(self.tmp),
                "--json",
            ]
        )
        self.assertNotEqual(code_empty, 0)
        self.assertIn("zero `gap_` tests", out_empty)

        cargo_pass = self._make_fake_cargo(["gap_plan_1_enforces_rule", "gap_plan_10_other"])
        code_ok, out_ok, _ = run_cutover(
            [
                "--gaps",
                str(checklist),
                "--tracker-cmd",
                f"{sys.executable} {tracker}",
                "--cargo-cmd",
                f"{sys.executable} {cargo_pass}",
                "--repo-root",
                str(self.tmp),
                "--json",
            ]
        )
        self.assertEqual(code_ok, 0, out_ok)
        self.assertTrue(json.loads(out_ok)["ok"])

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
        (proj_moved / ".anvil").chmod(stat.S_IRUSR | stat.S_IXUSR)

        before = snapshot_tree(self.tmp)

        code_c, out_c, _ = run_cutover(["--project", str(proj_claimed), "--home", str(home), "--json"])
        self.assertNotEqual(code_c, 0)
        pc = json.loads(out_c)
        self.assertEqual(pc["status"], "incomplete")
        self.assertEqual(pc["active_claims"][0]["claim_id"], "CLM-ACTIVE-1")

        code_r, out_r, _ = run_cutover(["--project", str(proj_ready), "--home", str(home), "--json"])
        self.assertEqual(code_r, 0, out_r)
        self.assertEqual(json.loads(out_r)["status"], "ready")

        code_m, out_m, _ = run_cutover(["--project", str(proj_moved), "--home", str(home), "--json"])
        self.assertEqual(code_m, 0, out_m)
        self.assertEqual(json.loads(out_m)["status"], "moved")

        tracker = self._make_fake_tracker([])
        code_mach, out_mach, _ = run_cutover(
            [
                "--machine",
                "--home",
                str(home),
                "--tracker-cmd",
                f"{sys.executable} {tracker}",
                "--rust-cmd",
                str(ANVIL_RS_BIN),
                "--services-json",
                str(services_file),
                "--project-dir",
                str(proj_claimed),
                "--project-dir",
                str(proj_ready),
                "--json",
            ]
        )
        self.assertEqual(code_mach, 0, out_mach)
        mach = json.loads(out_mach)
        self.assertEqual(mach["web_service"]["kind"], "python-anvil")
        codex_entry = next(a for a in mach["agents"] if a["agent"] == "codex")
        self.assertTrue(codex_entry["python_anvil_present"])
        self.assertEqual(len(mach["projects_with_claims_or_open_tasks"]), 2)

        code_ret, out_ret, _ = run_cutover(
            [
                "--retired",
                "--home",
                str(home),
                "--tracker-cmd",
                f"{sys.executable} {tracker}",
                "--services-json",
                str(services_file),
                "--json",
            ]
        )
        self.assertNotEqual(code_ret, 0)
        ret = json.loads(out_ret)
        self.assertTrue(ret["remaining_plugins"])
        self.assertTrue(ret["remaining_services"])

        # Remove fake tracker script from snapshot comparison (created after `before`).
        after = snapshot_tree(self.tmp)
        after.pop("fake_anvil.py", None)
        self.assertEqual(after, before, "read-only modes must leave all state byte-identical")

    def test_carry_drops_finished_tasks_and_deps_preserves_rest_and_anvil_rs_parses_it(self) -> None:
        self.assertTrue(
            ANVIL_RS_BIN.is_file(),
            f"expected built anvil-rs binary at {ANVIL_RS_BIN}; run `cargo build --locked -p anvil-cli`",
        )
        source_prd = self.tmp / "feature-x.md"
        source_text = """# Project: Feature X Cutover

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

### T001: Finished foundation task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Foundation landed.
**Verification:**
- `cargo test`

### T002: Unfinished second task

**Feature:** F001
**Priority:** high
**Dependencies:** T001
**Acceptance criteria:**
- Builds on foundation (note: T001 context stays in prose).
**Verification:**
- `cargo test`

### T003: Closed helper task

**Feature:** F001
**Priority:** medium
**Dependencies:** T001
**Acceptance criteria:**
- Helper closed.
**Verification:**
- `cargo test`

### T004: Unfinished fourth task

**Feature:** F001
**Priority:** medium
**Dependencies:** T001, T002, T003
**Acceptance criteria:**
- Depends on T002 after T001 and T003 finish.
**Verification:**
- `cargo test`

### T005: Unfinished fifth task

**Feature:** F001
**Priority:** low
**Dependencies:**
- T003
- T004
**Acceptance criteria:**
- Depends on T004 cleanly.
**Verification:**
- `cargo test`
"""
        source_prd.write_text(source_text, encoding="utf-8")
        tasks_file = self.tmp / "tasks.json"
        tasks_file.write_text(
            json.dumps(
                [
                    {"task_id": "feature-x:T001", "prd_id": "PRD-feature-x", "status": "done"},
                    {"task_id": "feature-x:T002", "prd_id": "PRD-feature-x", "status": "ready"},
                    {"task_id": "feature-x:T003", "prd_id": "PRD-feature-x", "status": "closed"},
                    {"task_id": "feature-x:T004", "prd_id": "PRD-feature-x", "status": "drafted"},
                    {"task_id": "feature-x:T005", "prd_id": "PRD-feature-x", "status": "ready"},
                ]
            ),
            encoding="utf-8",
        )
        out_dir = self.tmp / "carried"
        source_before = source_prd.read_bytes()

        code, out, err = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "feature-x",
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(out_dir),
                "--json",
            ]
        )
        self.assertEqual(code, 0, f"{out}\n{err}")
        res = json.loads(out)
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
        self.assertIn("- T004\n", carried)
        # Other prose references remain preserved verbatim.
        self.assertIn("T001 context stays in prose", carried)
        self.assertIn("R001: Preserve remaining tasks and prose verbatim.", carried)

        # Existing destination file refuses and leaves destination byte-identical.
        dest_before = dest.read_bytes()
        code_dup, out_dup, _ = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "feature-x",
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(out_dir),
                "--json",
            ]
        )
        self.assertNotEqual(code_dup, 0)
        self.assertIn("already exists", out_dup)
        self.assertEqual(dest.read_bytes(), dest_before)

        # Existing symlink (including dangling symlink) at destination refuses without clobbering.
        sym_dir = self.tmp / "carried-sym"
        sym_dir.mkdir()
        dangling_target = self.tmp / "never-create-me.md"
        sym_dest = sym_dir / "feature-x.md"
        sym_dest.symlink_to(dangling_target)
        code_sym, out_sym, _ = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "feature-x",
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(sym_dir),
                "--json",
            ]
        )
        self.assertNotEqual(code_sym, 0)
        self.assertIn("already exists", out_sym)
        self.assertTrue(sym_dest.is_symlink())
        self.assertFalse(dangling_target.exists())

        # Verify built `anvil-rs` accepts and parses the carried PRD cleanly!
        rs_home = self.tmp / "rs-home"
        rs_repo = self.tmp / "rs-repo"
        rs_home.mkdir()
        rs_repo.mkdir()
        env = {**os.environ, "HOME": str(rs_home), "ANVIL_RS_HOME": str(rs_home / ".anvil-rs")}
        init_proc = subprocess.run(
            [str(ANVIL_RS_BIN), "--cwd", str(rs_repo), "--json", "init", "--name", "CarryCheck"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(init_proc.returncode, 0, init_proc.stdout + init_proc.stderr)
        parse_proc = subprocess.run(
            [
                str(ANVIL_RS_BIN),
                "--cwd",
                str(rs_repo),
                "--json",
                "prd",
                "parse",
                "--id",
                "feature-x",
                "--file",
                str(dest),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(parse_proc.returncode, 0, parse_proc.stdout + parse_proc.stderr)
        parsed_json = json.loads(parse_proc.stdout)
        self.assertEqual(parsed_json["data"]["task_count"], 3)

    def test_carry_preserves_unfinished_cross_prd_dependency_with_same_bare_number(self) -> None:
        source_prd = self.tmp / "feature-x.md"
        source_prd.write_text(
            """# Project: Cross-PRD Dep Safety

## Tasks

### T001: Finished local task

**Priority:** high

### T003: Unfinished inline cross-PRD dep

**Priority:** high
**Dependencies:** T001, other-prd:T001, PRD-other-prd:T001

### T004: Unfinished bullet cross-PRD dep

**Priority:** medium
**Dependencies:**
- T001
- feature-x:T001
- other-prd:T001
""",
            encoding="utf-8",
        )
        tasks_file = self.tmp / "cross-tasks.json"
        tasks_file.write_text(
            json.dumps(
                [
                    {"task_id": "feature-x:T001", "prd_id": "PRD-feature-x", "status": "done"},
                    {"task_id": "feature-x:T003", "prd_id": "PRD-feature-x", "status": "ready"},
                    {"task_id": "feature-x:T004", "prd_id": "PRD-feature-x", "status": "ready"},
                    {"task_id": "other-prd:T001", "prd_id": "PRD-other-prd", "status": "ready"},
                ]
            ),
            encoding="utf-8",
        )
        out_dir = self.tmp / "cross-out"
        code, out, err = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "feature-x",
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(out_dir),
                "--json",
            ]
        )
        self.assertEqual(code, 0, f"{out}\n{err}")
        carried = (out_dir / "feature-x.md").read_text(encoding="utf-8")
        self.assertNotIn("### T001:", carried)
        self.assertIn("**Dependencies:** other-prd:T001, PRD-other-prd:T001", carried)
        self.assertNotIn("- T001\n", carried)
        self.assertNotIn("- feature-x:T001\n", carried)
        self.assertIn("- other-prd:T001\n", carried)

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
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.commit()
        finally:
            conn.close()
        for suffix in ("-shm", "-wal"):
            sidecar = legacy_dir / f"state.db{suffix}"
            if sidecar.exists():
                sidecar.unlink()
        (legacy_dir / "MOVED.md").write_text("Moved to anvil-rs\n", encoding="utf-8")
        (proj / ".anvil-rs").mkdir(parents=True, exist_ok=True)
        create_sqlite_state(proj / ".anvil-rs" / "state.db", tasks=[], claims=[])

        # Lock legacy dir + DB read-only (`chmod -R a-w`).
        for item in sorted(legacy_dir.rglob("*"), reverse=True):
            item.chmod(0o444 if item.is_file() else 0o555)
        legacy_dir.chmod(0o555)
        try:
            code, out, err = run_cutover(
                ["--project", str(proj), "--home", str(self.tmp), "--json"]
            )
            self.assertEqual(code, 0, f"{out}\n{err}")
            payload = json.loads(out)
            self.assertEqual(payload["status"], "moved")
            self.assertEqual(payload["errors"], [])
            self.assertEqual(len(payload["legacy_open_tasks"]), 1)
            self.assertFalse((legacy_dir / "state.db-shm").exists())
        finally:
            legacy_dir.chmod(0o755)
            for item in legacy_dir.rglob("*"):
                item.chmod(0o644 if item.is_file() else 0o755)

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
        code_block, _out, _err = run_cutover(["--gaps", str(bad_gaps), "--json"])
        self.assertNotEqual(code_block, 0, "failed gap check must block switch")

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
        code_proj, out_proj, _ = run_cutover(["--project", str(proj), "--home", str(self.tmp), "--json"])
        self.assertEqual(code_proj, 0, out_proj)
        self.assertEqual(json.loads(out_proj)["status"], "ready")
        self.assertEqual((legacy_dir / "state.db").read_bytes(), db_before)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 300.0, "return drill must finish well under 5 minutes")


if __name__ == "__main__":
    unittest.main()
