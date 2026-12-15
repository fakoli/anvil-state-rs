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


def run_cutover(
    args: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run `scripts/cutover_check.py` in a subprocess and capture `(code, stdout, stderr)`."""
    proc_env = {**os.environ, **env} if env is not None else None
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=str(cwd or REPO_ROOT),
        env=proc_env,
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

    def test_gaps_six_column_tables_summary_skip_already_fixed_after_cutover_and_space_refs(self) -> None:
        tracker = self._make_fake_tracker(
            [
                {"task_id": "v0.5-plan-fidelity:T001", "prd_id": "PRD-v0.5-plan-fidelity", "status": "done"},
                {"task_id": "v0.5-plan-fidelity:T009", "prd_id": "PRD-v0.5-plan-fidelity", "status": "ready"},
            ]
        )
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
        code, out, err = run_cutover(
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
        self.assertEqual(code, 0, f"{out}\n{err}")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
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
        bad_code, bad_out, _ = run_cutover(
            [
                "--gaps",
                str(bad_6col),
                "--tracker-cmd",
                f"{sys.executable} {tracker}",
                "--cargo-cmd",
                f"{sys.executable} {cargo}",
                "--repo-root",
                str(self.tmp),
                "--json",
            ]
        )
        self.assertNotEqual(bad_code, 0)
        bad_reasons = "\n".join(e["reason"] for e in json.loads(bad_out)["errors"])
        self.assertIn("PLAN-2", bad_reasons)
        self.assertIn("unfinished", bad_reasons)
        self.assertIn("PLAN-3", bad_reasons)
        self.assertIn("not PRD-qualified", bad_reasons)
        self.assertIn("PLAN-8", bad_reasons)
        self.assertIn("gap_plan_8_", bad_reasons)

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
        self.assertNotIn("- T004\n", carried)
        self.assertIn("**Dependencies:** T004", carried)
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

        # Approve, plan, and assert actual parsed dependency edges inside `anvil-rs` (F001).
        for subcmd in (
            ["prd", "approve", "--prd", "feature-x"],
            ["plan", "--prd", "feature-x"],
        ):
            proc = subprocess.run(
                [str(ANVIL_RS_BIN), "--cwd", str(rs_repo), "--json", *subcmd],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deps_by_bare: dict[str, list[str]] = {}
        for bare_tid in ("T002", "T004", "T005"):
            show_proc = subprocess.run(
                [str(ANVIL_RS_BIN), "--cwd", str(rs_repo), "--json", "show", f"feature-x:{bare_tid}"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(show_proc.returncode, 0, show_proc.stdout + show_proc.stderr)
            show_data = json.loads(show_proc.stdout)["data"]
            task_obj = show_data.get("task", show_data)
            raw_deps = task_obj["depends_on"]
            deps_by_bare[bare_tid] = [str(d).split(":", 1)[-1] for d in raw_deps]
        self.assertEqual(deps_by_bare["T002"], [])
        self.assertEqual(deps_by_bare["T004"], ["T002"])
        self.assertEqual(deps_by_bare["T005"], ["T004"])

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
        tasks_file.write_text(
            json.dumps(
                [
                    {"task_id": "feature-x:T001", "prd_id": "PRD-feature-x", "status": "done"},
                    {"task_id": "feature-x:T003", "prd_id": "PRD-feature-x", "status": "ready"},
                    {"task_id": "feature-x:T004", "prd_id": "PRD-feature-x", "status": "ready"},
                    {"task_id": "other-prd:T001", "prd_id": "PRD-other-prd", "status": "ready"},
                    {"task_id": "other-prd:T002", "prd_id": "PRD-other-prd", "status": "done"},
                    {"task_id": "other-prd:T003", "prd_id": "PRD-other-prd", "status": "done"},
                    {"task_id": "T004", "status": "done"},
                ]
            ),
            encoding="utf-8",
        )
        # Omitting --prd on multi-PRD task list must fail closed (F005).
        out_missing_prd = self.tmp / "cross-out-no-prd"
        code_no_prd, out_no_prd, _ = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(out_missing_prd),
                "--json",
            ]
        )
        self.assertNotEqual(code_no_prd, 0)
        self.assertFalse(json.loads(out_no_prd)["ok"])

        # With --prd feature-x and NO --allow-cross-prd-deps: fails closed with actionable error (F003).
        out_dir_blocked = self.tmp / "cross-out-blocked"
        code_blk, out_blk, _ = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "feature-x",
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(out_dir_blocked),
                "--json",
            ]
        )
        self.assertNotEqual(code_blk, 0)
        blk_payload = json.loads(out_blk)
        self.assertFalse(blk_payload["ok"])
        self.assertIn("**Depends on PRDs:** other-prd", blk_payload["error"])
        self.assertFalse((out_dir_blocked / "feature-x.md").exists())

        # With --prd feature-x --allow-cross-prd-deps: finished other-prd:T003 & unqualified T004 do NOT
        # drop local T003/T004, finished other-prd:T002 IS stripped, and unfinished other-prd:T001 stays.
        out_dir = self.tmp / "cross-out"
        code, out, err = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "feature-x",
                "--allow-cross-prd-deps",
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
        self.assertIn("### T003:", carried)
        self.assertIn("### T004:", carried)
        self.assertIn("**Dependencies:** other-prd:T001, PRD-other-prd:T001", carried)
        self.assertIn("**Dependencies:** other-prd:T001\n", carried)
        self.assertNotIn("other-prd:T002", carried)
        self.assertNotIn("- T001\n", carried)
        self.assertNotIn("- feature-x:T001\n", carried)

    def test_carry_normalizes_same_prd_qualified_and_blank_line_bullets_for_anvil_rs(self) -> None:
        self.assertTrue(
            ANVIL_RS_BIN.is_file(),
            f"expected built anvil-rs binary at {ANVIL_RS_BIN}; run `cargo build --locked -p anvil-cli`",
        )
        source_prd = self.tmp / "norm-prd.md"
        source_prd.write_text(
            """# Project: Normalization Check

## Summary

Verify same-PRD qualified dependencies and blank-line-separated bullet dependencies parse cleanly.

## Goals

- Keep carried dependencies valid for anvil-rs.

## Requirements

- R001: Keep dependencies valid for anvil-rs.

## Features

### F001: Core

**Requirements:** R001

## Tasks

### T001: Finished foundation

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Done.
**Verification:**
- `cargo test`

### T002: Unfinished base

**Feature:** F001
**Priority:** high
**Dependencies:** norm-prd:T001
**Acceptance criteria:**
- Ready.
**Verification:**
- `cargo test`

### T004: Inline same-PRD qualified dep

**Feature:** F001
**Priority:** medium
**Dependencies:** norm-prd:T001, norm-prd:T002, PRD-norm-prd:T002
**Acceptance criteria:**
- Normalized to bare T002.
**Verification:**
- `cargo test`

### T005: Blank-line-separated bullet deps

**Feature:** F001
**Priority:** low
**Dependencies:**

- T001
- norm-prd:T004

**Acceptance criteria:**
- Normalized to bare T004 with trailing blank line preserved.
**Verification:**
- `cargo test`
""",
            encoding="utf-8",
        )
        tasks_file = self.tmp / "norm-tasks.json"
        tasks_file.write_text(
            json.dumps(
                [
                    {"task_id": "norm-prd:T001", "prd_id": "PRD-norm-prd", "status": "done"},
                    {"task_id": "norm-prd:T002", "prd_id": "PRD-norm-prd", "status": "ready"},
                    {"task_id": "norm-prd:T004", "prd_id": "PRD-norm-prd", "status": "ready"},
                    {"task_id": "norm-prd:T005", "prd_id": "PRD-norm-prd", "status": "ready"},
                ]
            ),
            encoding="utf-8",
        )
        out_dir = self.tmp / "norm-out"
        code, out, err = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "norm-prd",
                "--tasks-json",
                str(tasks_file),
                "--out",
                str(out_dir),
                "--json",
            ]
        )
        self.assertEqual(code, 0, f"{out}\n{err}")
        dest = out_dir / "norm-prd.md"
        carried = dest.read_text(encoding="utf-8")
        self.assertIn("**Dependencies:** T002\n", carried)
        self.assertIn("**Dependencies:** T004\n\n**Acceptance criteria:**", carried)
        self.assertNotIn("norm-prd:", carried)

        rs_home = self.tmp / "norm-rs-home"
        rs_repo = self.tmp / "norm-rs-repo"
        rs_home.mkdir()
        rs_repo.mkdir()
        env = {**os.environ, "HOME": str(rs_home), "ANVIL_RS_HOME": str(rs_home / ".anvil-rs")}
        for subcmd in (
            ["init", "--name", "NormCheck"],
            ["prd", "parse", "--id", "norm-prd", "--file", str(dest)],
            ["prd", "approve", "--prd", "norm-prd"],
            ["plan", "--prd", "norm-prd"],
        ):
            proc = subprocess.run(
                [str(ANVIL_RS_BIN), "--cwd", str(rs_repo), "--json", *subcmd],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        for bare_tid, expected_deps in (("T002", []), ("T004", ["T002"]), ("T005", ["T004"])):
            show_proc = subprocess.run(
                [str(ANVIL_RS_BIN), "--cwd", str(rs_repo), "--json", "show", f"norm-prd:{bare_tid}"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(show_proc.returncode, 0, show_proc.stdout + show_proc.stderr)
            show_data = json.loads(show_proc.stdout)["data"]
            task_obj = show_data.get("task", show_data)
            got = [str(d).split(":", 1)[-1] for d in task_obj["depends_on"]]
            self.assertEqual(got, expected_deps)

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
        envelope_file.write_text(
            json.dumps(
                {
                    "ok": True,
                    "command": "list",
                    "data": {
                        "tasks": [
                            {"task_id": "env-prd:T001", "prd_id": "PRD-env-prd", "status": "done"},
                            {"task_id": "env-prd:T002", "prd_id": "PRD-env-prd", "status": "ready"},
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )
        out_dir = self.tmp / "env-out"
        code, out, err = run_cutover(
            [
                "--carry",
                str(source_prd),
                "--prd",
                "env-prd",
                "--tasks-json",
                str(envelope_file),
                "--out",
                str(out_dir),
                "--json",
            ]
        )
        self.assertEqual(code, 0, f"{out}\n{err}")
        res = json.loads(out)
        self.assertEqual(res["dropped_tasks"], 1)
        self.assertEqual(res["kept_tasks"], 1)

        for idx, bad_json in enumerate(("null", '"oops"', '{"tasks": "not-a-list"}', "[123]")):
            bad_file = self.tmp / f"bad-{idx}.json"
            bad_file.write_text(bad_json, encoding="utf-8")
            bad_code, bad_out, bad_err = run_cutover(
                [
                    "--carry",
                    str(source_prd),
                    "--prd",
                    "env-prd",
                    "--tasks-json",
                    str(bad_file),
                    "--out",
                    str(self.tmp / f"bad-out-{idx}"),
                    "--json",
                ]
            )
            self.assertNotEqual(bad_code, 0, f"{bad_out}\n{bad_err}")
            self.assertEqual(bad_err.strip(), "")
            self.assertFalse(json.loads(bad_out)["ok"])

    def test_project_fails_nonzero_on_incomplete_and_resolves_canonical_rust_home_keys(self) -> None:
        self.assertTrue(
            ANVIL_RS_BIN.is_file(),
            f"expected built anvil-rs binary at {ANVIL_RS_BIN}; run `cargo build --locked -p anvil-cli`",
        )
        # 1. Incomplete project (legacy + Rust both exist, legacy NOT locked) must exit non-zero (F003).
        proj_inc = self.tmp / "proj-incomplete"
        create_sqlite_state(proj_inc / ".anvil" / "state.db", tasks=[], claims=[])
        create_sqlite_state(proj_inc / ".anvil-rs" / "state.db", tasks=[], claims=[])
        code_inc, out_inc, _ = run_cutover(["--project", str(proj_inc), "--home", str(self.tmp), "--json"])
        self.assertNotEqual(code_inc, 0)
        payload_inc = json.loads(out_inc)
        self.assertFalse(payload_inc["ok"])
        self.assertEqual(payload_inc["status"], "incomplete")

        # 1b. Writable legacy dir WITH MOVED.md alongside .anvil-rs must STILL be incomplete (F005).
        (proj_inc / ".anvil" / "MOVED.md").write_text("Moved to anvil-rs\n", encoding="utf-8")
        code_inc2, out_inc2, _ = run_cutover(["--project", str(proj_inc), "--home", str(self.tmp), "--json"])
        self.assertNotEqual(code_inc2, 0)
        payload_inc2 = json.loads(out_inc2)
        self.assertFalse(payload_inc2["ok"])
        self.assertEqual(payload_inc2["status"], "incomplete")
        self.assertFalse(payload_inc2["legacy_locked"])

        # 2. Uppercase/punctuation project initialized via real `anvil-rs init --layout home`
        # under custom ANVIL_RS_HOME resolves exact canonical workspace key (F002, F009).
        custom_rs_home = self.tmp / "custom-rs-home"
        proj_upper = self.tmp / "My.App_One"
        proj_upper.mkdir()
        init_env = {**os.environ, "HOME": str(self.tmp), "ANVIL_RS_HOME": str(custom_rs_home)}
        init_proc = subprocess.run(
            [str(ANVIL_RS_BIN), "--cwd", str(proj_upper), "--json", "init", "--layout", "home", "--name", "MyApp"],
            env=init_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(init_proc.returncode, 0, init_proc.stdout + init_proc.stderr)
        expected_state_dir = Path(json.loads(init_proc.stdout)["data"]["state_dir"]).resolve()

        code_env, out_env, err_env = run_cutover(
            ["--project", str(proj_upper), "--home", str(self.tmp), "--json"],
            env={"ANVIL_RS_HOME": str(custom_rs_home)},
        )
        self.assertEqual(code_env, 0, f"{out_env}\n{err_env}")
        payload_env = json.loads(out_env)
        self.assertEqual(payload_env["status"], "moved")
        self.assertEqual(Path(payload_env["rust_state_dir"]).resolve(), expected_state_dir)

        # 3. Two projects sharing prefix (`app` and `app-v2`): `app-v2` has an active claim, `app` does not (F009).
        app_a = self.tmp / "app"
        app_b = self.tmp / "app-v2"
        app_a.mkdir()
        app_b.mkdir()
        init_b = subprocess.run(
            [str(ANVIL_RS_BIN), "--cwd", str(app_b), "--json", "init", "--layout", "home", "--name", "AppV2"],
            env=init_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(init_b.returncode, 0, init_b.stdout + init_b.stderr)
        app_b_state_dir = Path(json.loads(init_b.stdout)["data"]["state_dir"])
        conn_b = sqlite3.connect(str(app_b_state_dir / "state.db"))
        try:
            conn_b.execute("PRAGMA foreign_keys = OFF")
            conn_b.execute(
                "INSERT INTO claims (claim_id, task_id, prd_id, holder, status, claimed_at, lease_expires_at, "
                "max_expires_at, last_progress_seq, last_renewed_progress_seq, renewed_count, conflict_files_json, updated_at) "
                "VALUES ('CLM-B1', 'default:T001', 'PRD-default', 'worker-b', 'active', "
                "'2026-12-14T00:00:00Z', '2026-12-14T01:00:00Z', '2026-12-14T02:00:00Z', 0, 0, 0, '[]', '2026-12-14T00:00:00Z')"
            )
            conn_b.commit()
        finally:
            conn_b.close()

        # `app-v2` fails non-zero due to its active claim.
        code_b, out_b, _ = run_cutover(
            ["--project", str(app_b), "--home", str(self.tmp), "--rust-home", str(custom_rs_home), "--json"]
        )
        self.assertNotEqual(code_b, 0, out_b)
        self.assertEqual(len(json.loads(out_b)["active_claims"]), 1)

        # `app` does NOT resolve `app-v2`'s workspace or claim!
        code_a, out_a, _ = run_cutover(
            ["--project", str(app_a), "--home", str(self.tmp), "--rust-home", str(custom_rs_home), "--json"]
        )
        self.assertEqual(code_a, 0, out_a)
        payload_a = json.loads(out_a)
        self.assertIsNone(payload_a["rust_state_dir"])
        self.assertEqual(payload_a["status"], "ready")

    def test_project_discovers_shared_state_and_claims_from_linked_git_worktree(self) -> None:
        self.assertTrue(
            ANVIL_RS_BIN.is_file(),
            f"expected built anvil-rs binary at {ANVIL_RS_BIN}; run `cargo build --locked -p anvil-cli`",
        )
        main_repo = self.tmp / "main-repo"
        wt_dir = self.tmp / "linked-wt"
        rs_home = self.tmp / "wt-rs-home"
        main_repo.mkdir()
        git_env = {
            **os.environ,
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

        init_env = {**os.environ, "HOME": str(self.tmp), "ANVIL_RS_HOME": str(rs_home)}
        init_proc = subprocess.run(
            [str(ANVIL_RS_BIN), "--cwd", str(main_repo), "--json", "init", "--layout", "home", "--name", "WtTest"],
            env=init_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(init_proc.returncode, 0, init_proc.stdout + init_proc.stderr)
        expected_state_dir = Path(json.loads(init_proc.stdout)["data"]["state_dir"]).resolve()

        # Inspecting from the linked worktree path resolves the exact main repo's home workspace!
        code_ok, out_ok, err_ok = run_cutover(
            ["--project", str(wt_dir), "--home", str(self.tmp), "--rust-home", str(rs_home), "--json"]
        )
        self.assertEqual(code_ok, 0, f"{out_ok}\n{err_ok}")
        payload_ok = json.loads(out_ok)
        self.assertEqual(Path(payload_ok["rust_state_dir"]).resolve(), expected_state_dir)
        self.assertEqual(payload_ok["status"], "moved")

        # Active claim in shared state DB is detected when checking the linked worktree path!
        conn = sqlite3.connect(str(expected_state_dir / "state.db"))
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute(
                "INSERT INTO claims (claim_id, task_id, prd_id, holder, status, claimed_at, lease_expires_at, "
                "max_expires_at, last_progress_seq, last_renewed_progress_seq, renewed_count, conflict_files_json, updated_at) "
                "VALUES ('CLM-WT1', 'default:T001', 'PRD-default', 'worker-wt', 'active', "
                "'2026-12-14T00:00:00Z', '2026-12-14T01:00:00Z', '2026-12-14T02:00:00Z', 0, 0, 0, '[]', '2026-12-14T00:00:00Z')"
            )
            conn.commit()
        finally:
            conn.close()
        code_clm, out_clm, _ = run_cutover(
            ["--project", str(wt_dir), "--home", str(self.tmp), "--rust-home", str(rs_home), "--json"]
        )
        self.assertNotEqual(code_clm, 0, out_clm)
        payload_clm = json.loads(out_clm)
        self.assertEqual(len(payload_clm["active_claims"]), 1)
        self.assertEqual(payload_clm["active_claims"][0]["claim_id"], "CLM-WT1")

    def test_project_reads_uncheckpointed_wal_in_writable_and_readonly_dirs_without_mutation(self) -> None:
        proj = self.tmp / "proj-uncheckpointed-wal"
        legacy_dir = proj / ".anvil"
        db_path = legacy_dir / "state.db"
        create_sqlite_state(db_path, tasks=[("T001", "PRD-default", "ready")], claims=[])

        # Write an active claim into `-wal` without checkpointing it into `state.db`.
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            # Hold a second read connection open during commit + close so SQLite keeps the `-wal` file intact.
            reader = sqlite3.connect(str(db_path))
            try:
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
            finally:
                reader.close()
        finally:
            conn.close()

        # Restore exact uncheckpointed db + wal state with zero `-shm` sidecar.
        for suffix in ("-shm", "-wal"):
            sidecar = legacy_dir / f"state.db{suffix}"
            if sidecar.exists():
                sidecar.unlink()
        db_path.write_bytes(saved_db)
        (legacy_dir / "state.db-wal").write_bytes(saved_wal)

        # 1. Writable dir: sees active claim from `-wal` AND does not create `-shm`.
        before = snapshot_tree(legacy_dir)
        code_w, out_w, err_w = run_cutover(["--project", str(proj), "--home", str(self.tmp), "--json"])
        self.assertNotEqual(code_w, 0, f"{out_w}\n{err_w}")
        payload_w = json.loads(out_w)
        self.assertEqual(payload_w["errors"], [])
        self.assertEqual(len(payload_w["active_claims"]), 1)
        self.assertEqual(payload_w["active_claims"][0]["claim_id"], "CLM-WAL")
        self.assertFalse((legacy_dir / "state.db-shm").exists())
        self.assertEqual(snapshot_tree(legacy_dir), before)

        # 2. Read-only dir (`chmod -R a-w`): STILL sees uncheckpointed active claim from `-wal`!
        for item in sorted(legacy_dir.rglob("*"), reverse=True):
            item.chmod(0o444 if item.is_file() else 0o555)
        legacy_dir.chmod(0o555)
        try:
            code_ro, out_ro, err_ro = run_cutover(["--project", str(proj), "--home", str(self.tmp), "--json"])
            self.assertNotEqual(code_ro, 0, f"{out_ro}\n{err_ro}")
            payload_ro = json.loads(out_ro)
            self.assertEqual(payload_ro["errors"], [])
            self.assertEqual(len(payload_ro["active_claims"]), 1)
            self.assertEqual(payload_ro["active_claims"][0]["claim_id"], "CLM-WAL")
        finally:
            legacy_dir.chmod(0o755)
            for item in legacy_dir.rglob("*"):
                item.chmod(0o644 if item.is_file() else 0o755)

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
        code_m, out_m, err_m = run_cutover(
            [
                "--machine",
                "--home",
                str(home),
                "--tracker-cmd",
                missing_tracker,
                "--rust-cmd",
                str(ANVIL_RS_BIN),
                "--services-json",
                str(services_file),
                "--json",
            ]
        )
        self.assertEqual(code_m, 0, f"{out_m}\n{err_m}")
        agents = {a["agent"]: a for a in json.loads(out_m)["agents"]}
        self.assertTrue(agents["codex"]["rust_anvil_present"])
        self.assertFalse(agents["codex"]["python_anvil_present"])
        self.assertTrue(agents["antigravity"]["rust_anvil_present"])
        self.assertFalse(agents["antigravity"]["python_anvil_present"])

        # --retired exits 0 with zero remaining plugins.
        code_r, out_r, err_r = run_cutover(
            [
                "--retired",
                "--home",
                str(home),
                "--tracker-cmd",
                missing_tracker,
                "--services-json",
                str(services_file),
                "--json",
            ]
        )
        self.assertEqual(code_r, 0, f"{out_r}\n{err_r}")
        ret = json.loads(out_r)
        self.assertTrue(ret["ok"])
        self.assertEqual(ret["remaining_plugins"], [])

        # Adding a genuine Python `anvil-state` reference flips python_anvil_present=True and fails --retired.
        (home / ".codex" / "legacy.toml").write_text(
            'install = "uv tool install anvil-state"\n',
            encoding="utf-8",
        )
        code_r2, out_r2, _ = run_cutover(
            [
                "--retired",
                "--home",
                str(home),
                "--tracker-cmd",
                missing_tracker,
                "--services-json",
                str(services_file),
                "--json",
            ]
        )
        self.assertNotEqual(code_r2, 0)
        ret2 = json.loads(out_r2)
        self.assertFalse(ret2["ok"])
        self.assertEqual(len(ret2["remaining_plugins"]), 1)
        self.assertEqual(ret2["remaining_plugins"][0]["agent"], "codex")


if __name__ == "__main__":
    unittest.main()
