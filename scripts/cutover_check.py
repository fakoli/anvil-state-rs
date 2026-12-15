#!/usr/bin/env python3
"""Read-only cutover preflight, machine/project/retirement checks, and PRD carry-over tool.

Strictly stdlib-only Python (3.12+). Never mutates repository files, Anvil or
Anvil-RS state directories, or claims. When `--project` or `--machine` inspects
a SQLite database with a non-empty `-wal` file, it copies the DB and `-wal`
into an ephemeral system temporary directory (`tempfile.TemporaryDirectory`)
for read-only querying so the source state directory is never touched. The only
persistent write performed by this script is `--carry`, which writes a brand-new
Markdown file with the same filename into `--out` and fails closed if the
destination already exists.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

FINISHED_TASK_STATUSES = frozenset({"done", "accepted", "closed", "withdrawn", "completed"})
OPEN_ANSWER_TOKENS = frozenset({"", "tbd", "todo", "open", "?", "-", "n/a", "pending", "unanswered"})
AGENT_DIRS = (
    ("claude-code", (".claude",)),
    ("codex", (".codex",)),
    ("pi", (".pi",)),
    ("antigravity", (".gemini", ".agents")),
)
MOVE_NOTE_FILENAMES = ("MOVED.md", "MOVED_TO_ANVIL_RS.txt", "MOVED_TO_ANVIL_RS.md")

PRD_QUALIFIED_TASK_RE = re.compile(
    r"^(?:PRD-)?([A-Za-z0-9][A-Za-z0-9._-]{0,59}):(T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})$"
)
SPACE_QUALIFIED_TASK_RE = re.compile(
    r"^`?(?:PRD-)?([A-Za-z0-9][A-Za-z0-9._-]{0,59})`?\s+`?(T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})`?$"
)
BARE_TASK_RE = re.compile(r"^(T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})$")
TASK_HEADING_RE = re.compile(
    r"^###\s+((?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}:)?T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})\b"
)
BOLD_DEPS_RE = re.compile(r"^(\s*)\*\*Dependencies:?\*\*:?(.*)$", re.IGNORECASE)
BULLET_RE = re.compile(r"^(\s*[-*+]\s+)(.*)$")
PYTHON_ANVIL_STATE_RE = re.compile(r"\banvil-state\b(?!-rs)")


def normalize_finding_id(finding_id: str) -> str:
    """Normalize a finding ID (for example `PLAN-1` -> `plan_1`)."""
    return re.sub(r"[^a-z0-9]+", "_", finding_id.strip().lower()).strip("_")


def normalize_prd_slug(raw_prd: str) -> str:
    """Normalize a PRD identifier by stripping an optional `PRD-` prefix."""
    cleaned = raw_prd.strip()
    if cleaned.startswith("PRD-"):
        return cleaned[4:]
    return cleaned


def run_cmd_capture(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 120,
) -> tuple[int, str, str]:
    """Run a read-only subprocess and return `(returncode, stdout, stderr)`."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out: {' '.join(cmd)}"


def split_command_arg(raw: str) -> list[str]:
    """Split a command override string into argv tokens safely."""
    import shlex

    tokens = shlex.split(raw)
    return tokens if tokens else [raw]


def unwrap_task_list(payload: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Unwrap a task list from raw list or `{\"data\": ...}` / `{\"tasks\": ...}` envelopes."""
    raw_list: Any = None
    if isinstance(payload, list):
        raw_list = payload
    elif isinstance(payload, dict):
        data = payload.get("data", payload)
        if isinstance(data, list):
            raw_list = data
        elif isinstance(data, dict):
            for key in ("tasks", "items"):
                if key in data:
                    raw_list = data[key]
                    break
    if not isinstance(raw_list, list):
        return [], "unrecognized task list JSON shape"
    if not all(isinstance(item, dict) for item in raw_list):
        return [], "task list JSON entries must all be objects"
    return raw_list, None


def extract_tracker_tasks(tracker_cmd: list[str], cwd: Path | None = None) -> tuple[list[dict[str, Any]], str | None]:
    """Query tasks read-only from the installed tracker (`<tracker> list --json`)."""
    code, out, err = run_cmd_capture([*tracker_cmd, "list", "--json"], cwd=cwd, timeout=30)
    if code != 0:
        return [], f"tracker `{ ' '.join(tracker_cmd) } list --json` exited {code}: {err.strip() or out.strip()}"
    try:
        payload = json.loads(out)
    except json.JSONDecodeError as exc:
        return [], f"tracker output is not valid JSON: {exc}"
    return unwrap_task_list(payload)


def build_qualified_task_map(tasks: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    """Map `(normalized_prd_slug, bare_task_id)` -> lowercase status string."""
    mapping: dict[tuple[str, str], str] = {}
    for task in tasks:
        raw_id = str(task.get("task_id") or task.get("id") or "").strip()
        raw_prd = str(task.get("prd_id") or task.get("prd") or "").strip()
        status = str(task.get("status") or "").strip().lower()
        if not raw_id:
            continue
        m_qual = PRD_QUALIFIED_TASK_RE.match(raw_id)
        if m_qual:
            prd_slug = normalize_prd_slug(m_qual.group(1))
            bare = m_qual.group(2)
        else:
            bare = raw_id.split(":", 1)[-1]
            prd_slug = normalize_prd_slug(raw_prd) if raw_prd else ""
        if prd_slug and bare:
            mapping[(prd_slug, bare)] = status
    return mapping


def normalize_task_reference(raw_ref: str) -> str:
    """Normalize `<prd>:Txxx` or space-separated `` `<prd>` Txxx `` references to `<prd>:Txxx`."""
    cleaned = raw_ref.strip()
    m_space = SPACE_QUALIFIED_TASK_RE.fullmatch(cleaned)
    if m_space:
        return f"{m_space.group(1)}:{m_space.group(2)}"
    return cleaned.strip("`").strip()


def _parse_gap_table_headers(parts: list[str]) -> tuple[dict[str, int] | None, bool]:
    """Classify a Markdown table header row as `(column_map, skip_table)`."""
    headers = [cell.lstrip("-* ").strip().strip("`").lower() for cell in parts]
    if not headers:
        return None, False
    first = headers[0]
    if first in {"answer", "status", "meaning"}:
        return None, True
    if first in {"id", "finding", "finding id", "gap", "gap id"}:
        col_map: dict[str, int] = {"id": 0}
        for idx, name in enumerate(headers[1:], start=1):
            if name in {"answer", "disposition", "decision"} and "answer" not in col_map:
                col_map["answer"] = idx
            elif name in {"where", "ref", "reference", "task"} and "where" not in col_map:
                col_map["where"] = idx
            elif name in {"when", "timing"} and "when" not in col_map:
                col_map["when"] = idx
            elif name in {"finding", "description", "summary"} and "finding" not in col_map:
                col_map["finding"] = idx
            elif name in {"note", "notes"} and "note" not in col_map:
                col_map["note"] = idx
        return col_map, False
    return None, False


def _classify_gap_entry(answer: str, timing: str) -> tuple[bool, bool, bool]:
    """Return `(is_before_cutover, is_after_cutover, is_fix)` strictly from answer & timing."""
    answer_lower = answer.strip().lower()
    timing_lower = timing.strip().lower()
    combined = f"{answer_lower} {timing_lower}"
    is_after_cutover = "after cutover" in timing_lower or "after-cutover" in timing_lower
    is_before_cutover = (not is_after_cutover) and (
        "before cutover" in combined or "before-cutover" in combined
    )
    is_already_fixed = "already fixed" in answer_lower
    is_fix = (
        (not is_already_fixed)
        and (not is_after_cutover)
        and bool(re.search(r"\bfix\b|\bfixed\b", answer_lower))
    )
    return is_before_cutover, is_after_cutover, is_fix


def parse_gap_checklist(path: Path) -> list[dict[str, Any]]:
    """Parse a gap register checklist file into structured finding records."""
    entries: list[dict[str, Any]] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    active_columns: dict[str, int] | None = None
    skip_table = False

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("<!--"):
            active_columns = None
            skip_table = False
            continue
        # Skip Markdown table separator rows like `| --- | --- |`
        if re.fullmatch(r"\|?[\s:|-]+\|?", stripped) and "-" in stripped:
            continue
        if "|" in stripped:
            parts = [cell.strip() for cell in stripped.strip("|").split("|")]
            header_map, is_summary_header = _parse_gap_table_headers(parts)
            if is_summary_header:
                active_columns = None
                skip_table = True
                continue
            if header_map is not None:
                active_columns = header_map
                skip_table = False
                continue
            if skip_table:
                continue

            if active_columns is not None:
                id_idx = active_columns["id"]
                finding_id = parts[id_idx].lstrip("-* ").strip().strip("`") if id_idx < len(parts) else ""
                ans_idx = active_columns.get("answer")
                when_idx = active_columns.get("when")
                where_idx = active_columns.get("where")
                answer = parts[ans_idx].strip("`") if ans_idx is not None and ans_idx < len(parts) else ""
                timing = parts[when_idx].strip("`") if when_idx is not None and when_idx < len(parts) else ""
                ref = parts[where_idx] if where_idx is not None and where_idx < len(parts) else ""
            else:
                finding_id = parts[0].lstrip("-* ").strip().strip("`")
                answer = parts[1].strip("`") if len(parts) > 1 else ""
                timing = parts[2].strip("`") if len(parts) > 2 else ""
                ref = parts[3] if len(parts) > 3 else ""
                # Support headerless 3-column rows: `ID | Answer/Timing | Ref`
                if len(parts) == 3:
                    ref = timing
                    timing = ""
            entries.append(
                {
                    "line": line_no,
                    "finding_id": finding_id,
                    "answer": answer,
                    "timing": timing,
                    "reference": ref,
                    "raw": raw_line,
                }
            )
            continue

        # Any non-table prose or bullet resets active table state.
        active_columns = None
        skip_table = False
        # Support simple bullet lines `- FINDING-ID: answer` (or missing answer `- FINDING-ID:`)
        m_bullet = re.match(r"^[-*]\s+([A-Za-z][A-Za-z0-9_-]*)\s*(?::\s*(.*))?$", stripped)
        if m_bullet:
            entries.append(
                {
                    "line": line_no,
                    "finding_id": m_bullet.group(1).strip(),
                    "answer": (m_bullet.group(2) or "").strip(),
                    "timing": "",
                    "reference": "",
                    "raw": raw_line,
                }
            )
    return entries


def discover_cargo_tests(cargo_cmd: list[str], repo_root: Path) -> tuple[list[str], str | None]:
    """Discover all workspace test names via `<cargo> test --workspace -- --list`."""
    code, out, err = run_cmd_capture(
        [*cargo_cmd, "test", "--workspace", "--", "--list"], cwd=repo_root, timeout=180
    )
    if code != 0:
        return [], f"cargo test --workspace -- --list exited {code}: {err.strip() or out.strip()}"
    tests: list[str] = []
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.endswith(": test"):
            tests.append(stripped[: -len(": test")].strip())
    return tests, None


def matching_gap_tests(discovered_tests: list[str], finding_id: str) -> list[str]:
    """Return discovered tests strictly matching `gap_<normalized_id>_` (trailing `_` enforced)."""
    norm = normalize_finding_id(finding_id)
    if not norm:
        return []
    prefix = f"gap_{norm}_"
    matches: list[str] = []
    for test_name in discovered_tests:
        leaf = test_name.rsplit("::", 1)[-1]
        if leaf.startswith(prefix) or test_name.startswith(prefix):
            matches.append(test_name)
    return matches


def run_gap_test_filter(cargo_cmd: list[str], repo_root: Path, filter_prefix: str) -> tuple[bool, str]:
    """Run matching workspace gap tests via `<cargo> test --workspace <filter_prefix>` and require pass."""
    code, out, err = run_cmd_capture(
        [*cargo_cmd, "test", "--workspace", filter_prefix], cwd=repo_root, timeout=180
    )
    if code != 0:
        detail = (err.strip() or out.strip()).splitlines()
        summary = detail[-1] if detail else f"exit {code}"
        return False, f"test `{filter_prefix}` failed (exit {code}): {summary}"
    passed_total = 0
    for m in re.finditer(r"test result:\s*ok\.\s*(\d+)\s+passed;\s*(\d+)\s+failed", out):
        passed_total += int(m.group(1))
        if int(m.group(2)) > 0:
            return False, f"test `{filter_prefix}` reported failures"
    if passed_total == 0:
        return False, f"test `{filter_prefix}` executed 0 passing tests"
    return True, f"{passed_total} passed"


def check_gaps(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Validate an R001 gap register checklist file."""
    gaps_path = Path(args.gaps)
    if not gaps_path.is_file():
        return 1, {"ok": False, "mode": "gaps", "file": str(gaps_path), "errors": [f"checklist not found: {gaps_path}"]}

    entries = parse_gap_checklist(gaps_path)
    errors: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []

    if not entries:
        errors.append({"line": 0, "finding_id": "", "reason": "checklist contains zero findings"})
        return 1, {"ok": False, "mode": "gaps", "file": str(gaps_path), "checked": checked, "errors": errors}

    needs_tracker = False
    needs_cargo = False
    for entry in entries:
        if entry["answer"].strip().lower() in OPEN_ANSWER_TOKENS:
            continue
        is_before_cutover, _is_after_cutover, is_fix = _classify_gap_entry(
            entry["answer"], entry["timing"]
        )
        if is_before_cutover:
            needs_tracker = True
        if is_fix:
            needs_cargo = True

    tracker_map: dict[tuple[str, str], str] = {}
    tracker_err: str | None = None
    if needs_tracker:
        tracker_tasks, tracker_err = extract_tracker_tasks(
            split_command_arg(args.tracker_cmd), cwd=Path(args.repo_root)
        )
        if tracker_err is None:
            tracker_map = build_qualified_task_map(tracker_tasks)

    discovered_tests: list[str] = []
    cargo_err: str | None = None
    all_gap_tests: list[str] = []
    if needs_cargo:
        discovered_tests, cargo_err = discover_cargo_tests(
            split_command_arg(args.cargo_cmd), Path(args.repo_root)
        )
        if cargo_err is None:
            all_gap_tests = [
                t for t in discovered_tests if t.rsplit("::", 1)[-1].startswith("gap_")
            ]

    for entry in entries:
        line_no = entry["line"]
        fid = entry["finding_id"]
        answer = entry["answer"].strip()
        timing = entry["timing"].strip()
        ref = entry["reference"].strip()
        entry_errors: list[str] = []

        if answer.lower() in OPEN_ANSWER_TOKENS:
            entry_errors.append(f"line {line_no} ({fid}): answer is omitted or still open ({answer!r})")
        else:
            is_before_cutover, _is_after_cutover, is_fix = _classify_gap_entry(answer, timing)

            if is_before_cutover:
                if tracker_err is not None:
                    entry_errors.append(f"line {line_no} ({fid}): {tracker_err}")
                else:
                    candidate_ref = normalize_task_reference(ref) if ref else ""
                    if not candidate_ref:
                        # Also allow task ID embedded in timing or answer
                        m_emb = re.search(
                            r"(?:PRD-)?[A-Za-z0-9][A-Za-z0-9._-]{0,59}:T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4}",
                            f"{timing} {answer}",
                        )
                        if m_emb:
                            candidate_ref = m_emb.group(0)
                    m_qual = PRD_QUALIFIED_TASK_RE.match(candidate_ref)
                    if not m_qual:
                        if BARE_TASK_RE.match(candidate_ref):
                            entry_errors.append(
                                f"line {line_no} ({fid}): bare task ID `{candidate_ref}` is not PRD-qualified; specify `<prd>:{candidate_ref}`"
                            )
                        else:
                            entry_errors.append(
                                f"line {line_no} ({fid}): 'before cutover' finding requires a PRD-qualified task ID (`<prd>:Txxx`), got {candidate_ref!r}"
                            )
                    else:
                        prd_slug = normalize_prd_slug(m_qual.group(1))
                        bare_tid = m_qual.group(2)
                        status = tracker_map.get((prd_slug, bare_tid))
                        if status is None:
                            entry_errors.append(
                                f"line {line_no} ({fid}): required task `{prd_slug}:{bare_tid}` not found in tracker"
                            )
                        elif status not in FINISHED_TASK_STATUSES:
                            entry_errors.append(
                                f"line {line_no} ({fid}): required task `{prd_slug}:{bare_tid}` is unfinished (status={status!r})"
                            )

            if is_fix:
                if cargo_err is not None:
                    entry_errors.append(f"line {line_no} ({fid}): {cargo_err}")
                elif not all_gap_tests:
                    entry_errors.append(
                        f"line {line_no} ({fid}): zero `gap_` tests discovered via `cargo test --workspace -- --list`"
                    )
                else:
                    norm_id = normalize_finding_id(fid)
                    matches = matching_gap_tests(discovered_tests, fid)
                    if not matches:
                        entry_errors.append(
                            f"line {line_no} ({fid}): missing matching `gap_{norm_id}_` test in `cargo test --workspace -- --list`"
                        )
                    else:
                        passed, detail = run_gap_test_filter(
                            split_command_arg(args.cargo_cmd),
                            Path(args.repo_root),
                            f"gap_{norm_id}_",
                        )
                        if not passed:
                            entry_errors.append(f"line {line_no} ({fid}): {detail}")

        for reason in entry_errors:
            errors.append({"line": line_no, "finding_id": fid, "reason": reason})
        checked.append(
            {
                "line": line_no,
                "finding_id": fid,
                "answer": answer,
                "ok": len(entry_errors) == 0,
            }
        )

    ok = len(errors) == 0
    return (0 if ok else 1), {
        "ok": ok,
        "mode": "gaps",
        "file": str(gaps_path),
        "total_findings": len(entries),
        "checked": checked,
        "errors": errors,
    }


def probe_version(cmd: list[str]) -> dict[str, Any]:
    """Read-only version probe for a binary."""
    resolved = shutil.which(cmd[0]) if len(cmd) == 1 else cmd[0]
    code, out, err = run_cmd_capture([*cmd, "--version"], timeout=10)
    if code == 0:
        return {
            "installed": True,
            "path": resolved or cmd[0],
            "version": (out.strip() or err.strip()).splitlines()[0] if (out.strip() or err.strip()) else "unknown",
        }
    return {"installed": False, "path": resolved, "version": None}


def probe_web_service(host: str, port: int, services_json: str | None) -> dict[str, Any]:
    """Read-only probe of the web service on `host:port` (or fixture services JSON)."""
    if services_json:
        try:
            data = json.loads(Path(services_json).read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError) as exc:
            return {"listening": False, "host": host, "port": port, "error": str(exc)}

    listening = False
    kind = "none"
    healthz_status: int | None = None
    try:
        with socket.create_connection((host, port), timeout=0.5):
            listening = True
    except OSError:
        listening = False

    if listening:
        url = f"http://{host}:{port}/api/v2/healthz"
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(url, timeout=1.0) as resp:  # noqa: S310
                healthz_status = resp.status
                body = resp.read(512).decode("utf-8", errors="replace")
                if resp.status == 200 and '"ok"' in body:
                    kind = "anvil-rs"
                else:
                    kind = "python-anvil-or-other"
        except (urllib.error.URLError, OSError):
            kind = "python-anvil-or-other"

    return {
        "listening": listening,
        "host": host,
        "port": port,
        "kind": kind,
        "healthz_status": healthz_status,
    }


def inspect_agent_installations(home_dir: Path) -> list[dict[str, Any]]:
    """Read-only scan of agent config/plugin directories under `home_dir`."""
    results: list[dict[str, Any]] = []
    for agent_name, rel_dirs in AGENT_DIRS:
        python_hits: list[str] = []
        rust_hits: list[str] = []
        for rel in rel_dirs:
            base = home_dir / rel
            if not base.is_dir():
                continue
            for root, _dirs, files in os.walk(base):
                root_path = Path(root)
                for fname in sorted(files):
                    fpath = root_path / fname
                    if fpath.is_symlink():
                        continue
                    rel_display = str(fpath.relative_to(home_dir))
                    lower_name = fname.lower()
                    if not (
                        lower_name.endswith((".json", ".toml", ".yaml", ".yml", ".md"))
                        or "anvil" in lower_name
                    ):
                        continue
                    try:
                        if fpath.stat().st_size > 256 * 1024:
                            continue
                        content = fpath.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    has_rust = "anvil-rs" in content or "anvil-rs" in rel_display
                    has_python = (
                        "anvil-mcp" in content
                        or bool(PYTHON_ANVIL_STATE_RE.search(content))
                        or "anvil-continuous-delivery" in content
                        or ("\"anvil\"" in content and not has_rust)
                    )
                    if has_rust:
                        rust_hits.append(rel_display)
                    if has_python:
                        python_hits.append(rel_display)
        results.append(
            {
                "agent": agent_name,
                "python_anvil_present": bool(python_hits),
                "rust_anvil_present": bool(rust_hits),
                "python_hits": sorted(set(python_hits)),
                "rust_hits": sorted(set(rust_hits)),
            }
        )
    return results


def _query_sqlite_uri(uri: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Open `uri` read-only and read active claims and open tasks."""
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        active_claims: list[dict[str, Any]] = []
        open_tasks: list[dict[str, Any]] = []
        if "claims" in tables:
            cols = {row[1] for row in cur.execute("PRAGMA table_info(claims)").fetchall()}
            claim_id_col = "claim_id" if "claim_id" in cols else "id"
            holder_col = "holder" if "holder" in cols else ("actor" if "actor" in cols else "''")
            if "status" in cols and "task_id" in cols:
                rows = cur.execute(
                    f"SELECT {claim_id_col}, task_id, {holder_col} FROM claims WHERE lower(status) = 'active'"
                ).fetchall()
                for cid, tid, holder in rows:
                    active_claims.append(
                        {"claim_id": str(cid), "task_id": str(tid), "holder": str(holder or "")}
                    )
        if "tasks" in tables:
            cols = {row[1] for row in cur.execute("PRAGMA table_info(tasks)").fetchall()}
            tid_col = "task_id" if "task_id" in cols else "id"
            prd_col = "prd_id" if "prd_id" in cols else "''"
            if "status" in cols:
                rows = cur.execute(
                    f"SELECT {tid_col}, {prd_col}, status FROM tasks"
                ).fetchall()
                for tid, prd, status in rows:
                    if str(status).strip().lower() not in FINISHED_TASK_STATUSES:
                        open_tasks.append(
                            {"task_id": str(tid), "prd_id": str(prd or ""), "status": str(status)}
                        )
        return active_claims, open_tasks
    finally:
        conn.close()


def _stat_sig(path: Path) -> tuple[int, int, int]:
    """Return `(st_ino, st_size, st_mtime_ns)` for copy-consistency verification."""
    st = path.stat()
    return (st.st_ino, st.st_size, st.st_mtime_ns)


def read_sqlite_claims_and_tasks(db_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str | None]:
    """Read active claims and open tasks from a SQLite state DB strictly read-only."""
    if not db_path.is_file():
        return [], [], None
    wal_path = db_path.parent / f"{db_path.name}-wal"
    has_nonempty_wal = False
    if wal_path.is_file():
        try:
            has_nonempty_wal = wal_path.stat().st_size > 0
        except OSError as exc:
            return [], [], f"cannot stat WAL file {wal_path}: {exc}"

    if has_nonempty_wal:
        try:
            with tempfile.TemporaryDirectory(prefix="anvil-cutover-ro-") as tmp_dir:
                tmp_root = Path(tmp_dir)
                tmp_db = tmp_root / db_path.name
                tmp_wal = tmp_root / wal_path.name
                for _attempt in range(3):
                    db_before = _stat_sig(db_path)
                    wal_before = _stat_sig(wal_path)
                    shutil.copyfile(db_path, tmp_db)
                    shutil.copyfile(wal_path, tmp_wal)
                    db_after = _stat_sig(db_path)
                    wal_after = _stat_sig(wal_path)
                    if db_before == db_after and wal_before == wal_after:
                        encoded_tmp = urllib.parse.quote(tmp_db.as_posix(), safe="/:")
                        active_claims, open_tasks = _query_sqlite_uri(f"file:{encoded_tmp}?mode=ro")
                        return active_claims, open_tasks, None
                return [], [], f"could not capture a consistent WAL snapshot of {db_path} after 3 attempts"
        except (OSError, sqlite3.Error) as exc:
            return [], [], f"sqlite read error on {db_path}: {exc}"

    encoded = urllib.parse.quote(db_path.as_posix(), safe="/:")
    immutable_uri = f"file:{encoded}?mode=ro&immutable=1"
    try:
        active_claims, open_tasks = _query_sqlite_uri(immutable_uri)
        return active_claims, open_tasks, None
    except sqlite3.Error as exc:
        return [], [], f"sqlite read error on {db_path}: {exc}"


def is_dir_read_only(path: Path) -> bool:
    """Return True if a directory has no user/group/other write bits set."""
    try:
        mode = path.stat().st_mode
        return (mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    except OSError:
        return False


def has_move_note(legacy_dir: Path) -> bool:
    """Return True if a moved-project note exists inside `legacy_dir`."""
    return any((legacy_dir / name).is_file() for name in MOVE_NOTE_FILENAMES)


MAX_WORKSPACE_SLUG_BYTES = 48
MAX_GITDIR_POINTER_BYTES = 4 * 1024


def _read_bounded_small_text(path: Path, max_bytes: int = MAX_GITDIR_POINTER_BYTES) -> str | None:
    """Read a small regular non-symlink text file safely with an upper byte bound."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def resolve_linked_worktree_main_root(canonical_checkout: Path) -> Path | None:
    """Mirror `anvil-store` `resolve_linked_worktree_main_root` (`prd_store.rs:130-189`)."""
    dot_git = canonical_checkout / ".git"
    if dot_git.is_symlink() or not dot_git.is_file():
        return None
    raw = _read_bounded_small_text(dot_git)
    if not raw:
        return None
    first_line = raw.splitlines()[0].strip() if raw.splitlines() else ""
    if not first_line.startswith("gitdir:"):
        return None
    target_raw = first_line[len("gitdir:") :].strip()
    if not target_raw:
        return None
    target_path = Path(target_raw)
    gitdir_abs = target_path if target_path.is_absolute() else (canonical_checkout / target_path)
    try:
        canonical_gitdir = gitdir_abs.resolve(strict=True)
    except OSError:
        return None
    if not canonical_gitdir.is_dir():
        return None

    commondir_raw = _read_bounded_small_text(canonical_gitdir / "commondir")
    if commondir_raw is not None and commondir_raw.strip():
        common_p = Path(commondir_raw.strip())
        joined = common_p if common_p.is_absolute() else (canonical_gitdir / common_p)
        try:
            common_git_dir = joined.resolve(strict=True)
        except OSError:
            return None
    else:
        parent = canonical_gitdir.parent
        if parent.name != "worktrees":
            return None
        common_git_dir = parent.parent

    if common_git_dir.name != ".git":
        return None
    try:
        main_root = common_git_dir.parent.resolve(strict=True)
    except OSError:
        return None
    return main_root if main_root.is_dir() else None


def canonicalize_repo_root(project_path: Path) -> Path:
    """Resolve symlinks and linked git worktree pointers to the main repository root."""
    canonical = project_path.resolve()
    main_root = resolve_linked_worktree_main_root(canonical)
    return main_root if main_root is not None else canonical


def sanitize_workspace_slug(raw: str) -> str:
    """Match `anvil-store` `sanitize_workspace_slug` (`prd_store.rs`)."""
    out: list[str] = []
    last_dash = False
    for ch in raw:
        if len(out) >= MAX_WORKSPACE_SLUG_BYTES:
            break
        if (ch.isascii() and ch.isalnum()) or ch == "_":
            out.append(ch.lower())
            last_dash = False
        elif not last_dash and out:
            out.append("-")
            last_dash = True
    while out and out[-1] == "-":
        out.pop()
    return "".join(out) if out else "workspace"


def workspace_key_for_root(canonical_root: Path) -> str:
    """Compute `<sanitized-lowercase-slug>-<sha256(canonical_posix_path)[:8]>` matching `anvil-store`."""
    resolved = canonicalize_repo_root(canonical_root)
    slug = sanitize_workspace_slug(resolved.name)
    normalized_path = resolved.as_posix().replace("\\", "/")
    hash8 = hashlib.sha256(normalized_path.encode("utf-8")).hexdigest()[:8]
    return f"{slug}-{hash8}"


def resolve_rust_home(home_dir: Path, rust_home_arg: str | None = None) -> Path:
    """Resolve Rust home directory: `--rust-home` -> `ANVIL_RS_HOME` -> `<home>/.anvil-rs`."""
    if rust_home_arg:
        return Path(rust_home_arg).expanduser()
    env_home = os.environ.get("ANVIL_RS_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser()
    return home_dir / ".anvil-rs"


def find_project_state_dirs(
    project_path: Path,
    home_dir: Path,
    rust_home: Path | None = None,
) -> tuple[Path | None, Path | None]:
    """Locate legacy (`.anvil`) and Rust (`.anvil-rs`) state directories for `project_path`."""
    resolved = canonicalize_repo_root(project_path)
    key = workspace_key_for_root(resolved)
    legacy = resolved / ".anvil"
    rust = resolved / ".anvil-rs"
    legacy_dir = legacy if legacy.is_dir() else None
    rust_dir = rust if rust.is_dir() else None

    if legacy_dir is None:
        cand = home_dir / ".anvil" / "workspaces" / key / ".anvil"
        if cand.is_dir():
            legacy_dir = cand
    if rust_dir is None:
        effective_rust_home = rust_home if rust_home is not None else resolve_rust_home(home_dir)
        cand = effective_rust_home / "workspaces" / key / ".anvil-rs"
        if cand.is_dir():
            rust_dir = cand
    return legacy_dir, rust_dir


def inspect_one_project(
    project_path: Path,
    home_dir: Path,
    rust_home: Path | None = None,
) -> dict[str, Any]:
    """Inspect one project directory read-only and classify as `ready`, `moved`, or `incomplete`."""
    legacy_dir, rust_dir = find_project_state_dirs(project_path, home_dir, rust_home=rust_home)
    legacy_claims: list[dict[str, Any]] = []
    legacy_open_tasks: list[dict[str, Any]] = []
    rust_claims: list[dict[str, Any]] = []
    rust_open_tasks: list[dict[str, Any]] = []
    errors: list[str] = []

    if legacy_dir is not None:
        for db_name in ("state.db", "anvil.db"):
            db_path = legacy_dir / db_name
            if db_path.is_file():
                c, t, err = read_sqlite_claims_and_tasks(db_path)
                legacy_claims.extend(c)
                legacy_open_tasks.extend(t)
                if err:
                    errors.append(err)
                break

    if rust_dir is not None:
        db_path = rust_dir / "state.db"
        if db_path.is_file():
            c, t, err = read_sqlite_claims_and_tasks(db_path)
            rust_claims.extend(c)
            rust_open_tasks.extend(t)
            if err:
                errors.append(err)

    all_active_claims = [*legacy_claims, *rust_claims]
    legacy_locked = legacy_dir is not None and is_dir_read_only(legacy_dir) and has_move_note(legacy_dir)

    if errors or all_active_claims:
        status = "incomplete"
    elif rust_dir is not None and (legacy_dir is None or legacy_locked):
        status = "moved"
    elif legacy_dir is not None and rust_dir is None:
        status = "ready"
    elif legacy_dir is not None and rust_dir is not None and not legacy_locked:
        status = "incomplete"
    else:
        status = "ready"

    return {
        "project": str(project_path),
        "status": status,
        "legacy_state_dir": str(legacy_dir) if legacy_dir else None,
        "legacy_locked": legacy_locked,
        "rust_state_dir": str(rust_dir) if rust_dir else None,
        "active_claims": all_active_claims,
        "legacy_open_tasks": legacy_open_tasks,
        "rust_open_tasks": rust_open_tasks,
        "errors": errors,
    }


def check_project(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Inspect a single project path and fail non-zero on active claims or incomplete state."""
    project_path = Path(args.project).resolve()
    home_dir = Path(args.home).expanduser()
    rust_home = resolve_rust_home(home_dir, getattr(args, "rust_home", None))
    if not project_path.is_dir():
        return 1, {"ok": False, "mode": "project", "error": f"project directory not found: {project_path}"}
    info = inspect_one_project(project_path, home_dir, rust_home=rust_home)
    ok = info["status"] in {"ready", "moved"}
    return (0 if ok else 1), {"ok": ok, "mode": "project", **info}


def check_machine(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Produce a read-only machine readiness report."""
    home_dir = Path(args.home).expanduser()
    rust_home = resolve_rust_home(home_dir, getattr(args, "rust_home", None))
    py_ver = probe_version(split_command_arg(args.tracker_cmd))
    rs_ver = probe_version(split_command_arg(args.rust_cmd))
    web = probe_web_service(args.web_host, args.web_port, args.services_json)
    agents = inspect_agent_installations(home_dir)

    projects: list[dict[str, Any]] = []
    for raw_proj in args.project_dir or []:
        p = Path(raw_proj).resolve()
        if p.is_dir():
            projects.append(inspect_one_project(p, home_dir, rust_home=rust_home))

    projects_with_activity = [
        p
        for p in projects
        if p["active_claims"] or p["legacy_open_tasks"] or p["rust_open_tasks"]
    ]
    return 0, {
        "ok": True,
        "mode": "machine",
        "versions": {"python_anvil": py_ver, "anvil_rs": rs_ver},
        "web_service": web,
        "agents": agents,
        "projects": projects,
        "projects_with_claims_or_open_tasks": projects_with_activity,
    }


def check_retired(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Report any remaining Python Anvil binaries, plugins, MCP configs, or services."""
    home_dir = Path(args.home).expanduser()
    py_ver = probe_version(split_command_arg(args.tracker_cmd))
    web = probe_web_service(args.web_host, args.web_port, args.services_json)
    agents = inspect_agent_installations(home_dir)

    remaining_binaries = [py_ver["path"]] if py_ver["installed"] else []
    remaining_plugins = [
        {"agent": a["agent"], "hits": a["python_hits"]}
        for a in agents
        if a["python_anvil_present"]
    ]
    remaining_services: list[dict[str, Any]] = []
    if web.get("listening") and web.get("kind") != "anvil-rs":
        remaining_services.append(web)

    clean = not remaining_binaries and not remaining_plugins and not remaining_services
    return (0 if clean else 1), {
        "ok": clean,
        "mode": "retired",
        "remaining_binaries": remaining_binaries,
        "remaining_plugins": remaining_plugins,
        "remaining_services": remaining_services,
    }


def is_task_finished(token: str, finished_ids: set[str], finished_bare: set[str]) -> bool:
    """Return True iff `token` matches a finished task without cross-PRD bare collisions."""
    cleaned = token.strip().strip("`")
    if not cleaned:
        return False
    if ":" in cleaned:
        dep_prd, dep_bare = cleaned.split(":", 1)
        normalized = f"{normalize_prd_slug(dep_prd)}:{dep_bare}"
        return cleaned in finished_ids or normalized in finished_ids
    return cleaned in finished_ids or cleaned in finished_bare


def normalize_kept_dependency(token: str, target_prd: str | None) -> tuple[str, str | None]:
    """Normalize unfinished same-PRD qualified deps to bare `Txxx`; flag cross-PRD deps."""
    cleaned = token.strip()
    bare_tok = cleaned.strip("`")
    if ":" in bare_tok:
        dep_prd_raw, dep_bare = bare_tok.split(":", 1)
        dep_prd = normalize_prd_slug(dep_prd_raw)
        if target_prd and dep_prd == target_prd:
            return dep_bare, None
        return cleaned, dep_prd
    return cleaned, None


def strip_finished_from_dep_list(
    raw_val: str,
    finished_ids: set[str],
    finished_bare: set[str],
    target_prd: str | None = None,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Filter finished task IDs out of a comma-separated dependency value.

    Returns `(kept_tokens, cross_prd_deps)` where each cross-PRD entry is `(raw_dep, dep_prd)`.
    """
    kept: list[str] = []
    cross_prd: list[tuple[str, str]] = []
    for token in raw_val.split(","):
        cleaned = token.strip()
        bare = cleaned.strip("`")
        if not bare or bare.lower() == "none":
            continue
        if is_task_finished(bare, finished_ids, finished_bare):
            continue
        norm_dep, other_prd = normalize_kept_dependency(cleaned, target_prd)
        if other_prd is not None:
            cross_prd.append((bare, other_prd))
        if norm_dep not in kept:
            kept.append(norm_dep)
    return kept, cross_prd


def rewrite_prd_carrying_unfinished(
    markdown: str,
    finished_ids: set[str],
    finished_bare: set[str],
    target_prd: str | None = None,
) -> tuple[str, int, int, list[tuple[str, str, str]]]:
    """Return `(new_markdown, kept_count, dropped_count, cross_prd_deps)`."""
    lines = markdown.splitlines(keepends=True)
    # Locate `## Tasks` section boundaries outside code fences.
    in_fence: tuple[str, int] | None = None
    tasks_start: int | None = None
    tasks_end: int = len(lines)

    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if in_fence is not None:
            ch, flen = in_fence
            run = len(stripped) - len(stripped.lstrip(ch))
            if run >= flen and stripped[run:].strip() == "":
                in_fence = None
            continue
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            run = len(stripped) - len(stripped.lstrip(ch))
            if run >= 3:
                in_fence = (ch, run)
                continue
        if stripped.startswith("## "):
            heading = stripped[3:].strip().lower()
            if tasks_start is None and heading == "tasks":
                tasks_start = idx
            elif tasks_start is not None:
                tasks_end = idx
                break

    if tasks_start is None:
        return markdown, 0, 0, []

    # Partition `lines[tasks_start+1 : tasks_end]` into preamble + `### <TaskId>` blocks.
    in_fence = None
    block_starts: list[tuple[int, str]] = []
    for idx in range(tasks_start + 1, tasks_end):
        stripped = lines[idx].lstrip()
        if in_fence is not None:
            ch, flen = in_fence
            run = len(stripped) - len(stripped.lstrip(ch))
            if run >= flen and stripped[run:].strip() == "":
                in_fence = None
            continue
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            run = len(stripped) - len(stripped.lstrip(ch))
            if run >= 3:
                in_fence = (ch, run)
                continue
        m_task = TASK_HEADING_RE.match(stripped)
        if m_task:
            block_starts.append((idx, m_task.group(1)))

    if not block_starts:
        return markdown, 0, 0, []

    out_lines: list[str] = list(lines[: block_starts[0][0]])
    kept_count = 0
    dropped_count = 0
    cross_prd_deps: list[tuple[str, str, str]] = []

    for b_idx, (start_i, task_id) in enumerate(block_starts):
        end_i = block_starts[b_idx + 1][0] if b_idx + 1 < len(block_starts) else tasks_end
        if is_task_finished(task_id, finished_ids, finished_bare):
            dropped_count += 1
            continue

        kept_count += 1
        block = lines[start_i:end_i]
        filtered_block: list[str] = []
        i = 0
        block_fence: tuple[str, int] | None = None
        while i < len(block):
            line = block[i]
            stripped = line.lstrip()
            if block_fence is not None:
                ch, flen = block_fence
                run = len(stripped) - len(stripped.lstrip(ch))
                if run >= flen and stripped[run:].strip() == "":
                    block_fence = None
                filtered_block.append(line)
                i += 1
                continue
            if stripped.startswith(("```", "~~~")):
                ch = stripped[0]
                run = len(stripped) - len(stripped.lstrip(ch))
                if run >= 3:
                    block_fence = (ch, run)
                filtered_block.append(line)
                i += 1
                continue

            m_dep = BOLD_DEPS_RE.match(line.rstrip("\r\n"))
            if m_dep:
                indent = m_dep.group(1)
                val = m_dep.group(2).strip()
                newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                if val:
                    kept_deps, inline_cross = strip_finished_from_dep_list(
                        val, finished_ids, finished_bare, target_prd=target_prd
                    )
                    for raw_dep, dep_prd in inline_cross:
                        cross_prd_deps.append((task_id, raw_dep, dep_prd))
                    if kept_deps:
                        filtered_block.append(
                            f"{indent}**Dependencies:** {', '.join(kept_deps)}{newline}"
                        )
                    i += 1
                    continue
                # Multiline bullet list under `**Dependencies:**` (including optional blank lines
                # before/between bullets) -> normalize to inline comma-separated syntax because
                # `anvil-core` `prd_parser.rs` only parses inline comma-separated deps.
                j = i + 1
                kept_ids: list[str] = []
                seen_bullet = False
                last_bullet_end = i + 1
                while j < len(block):
                    b_line = block[j]
                    if b_line.strip() == "":
                        j += 1
                        continue
                    m_bul = BULLET_RE.match(b_line.rstrip("\r\n"))
                    if not m_bul:
                        break
                    seen_bullet = True
                    item_raw = m_bul.group(2).strip()
                    item_val = item_raw.strip("`")
                    if (
                        item_val
                        and item_val.lower() != "none"
                        and not is_task_finished(item_val, finished_ids, finished_bare)
                    ):
                        norm_dep, other_prd = normalize_kept_dependency(item_raw, target_prd)
                        if other_prd is not None:
                            cross_prd_deps.append((task_id, item_val, other_prd))
                        if norm_dep not in kept_ids:
                            kept_ids.append(norm_dep)
                    j += 1
                    last_bullet_end = j
                if seen_bullet:
                    if kept_ids:
                        filtered_block.append(
                            f"{indent}**Dependencies:** {', '.join(kept_ids)}{newline}"
                        )
                    i = last_bullet_end
                    continue
                i += 1
                continue

            filtered_block.append(line)
            i += 1

        out_lines.extend(filtered_block)

    out_lines.extend(lines[tasks_end:])
    return "".join(out_lines), kept_count, dropped_count, cross_prd_deps


def carry_prd(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Write a carried-over PRD Markdown file with unfinished tasks only into `--out`."""
    source_path = Path(args.carry)
    if not source_path.is_file():
        return 1, {"ok": False, "mode": "carry", "error": f"source PRD not found: {source_path}"}
    if not args.out:
        return 1, {"ok": False, "mode": "carry", "error": "--out DIR is required with --carry"}

    out_dir = Path(args.out)
    dest_path = out_dir / source_path.name
    if dest_path.exists() or dest_path.is_symlink():
        return 1, {
            "ok": False,
            "mode": "carry",
            "error": f"destination already exists and will not be overwritten: {dest_path}",
        }

    if args.tasks_json:
        try:
            raw_tasks = json.loads(Path(args.tasks_json).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return 1, {"ok": False, "mode": "carry", "error": f"failed reading --tasks-json: {exc}"}
        tasks, err = unwrap_task_list(raw_tasks)
        if err is not None:
            return 1, {"ok": False, "mode": "carry", "error": f"invalid --tasks-json: {err}"}
    else:
        tasks, err = extract_tracker_tasks(
            split_command_arg(args.tracker_cmd), cwd=Path(args.repo_root)
        )
        if err is not None:
            return 1, {"ok": False, "mode": "carry", "error": err}

    parsed_tasks: list[tuple[str, str, str, str]] = []
    distinct_prds: set[str] = set()
    has_unqualified_prd = False
    for task in tasks:
        status = str(task.get("status") or "").strip().lower()
        raw_tid = str(task.get("task_id") or task.get("id") or "").strip()
        raw_prd = str(task.get("prd_id") or task.get("prd") or "").strip()
        m_qual = PRD_QUALIFIED_TASK_RE.match(raw_tid)
        if m_qual:
            task_prd = normalize_prd_slug(m_qual.group(1))
            bare = m_qual.group(2)
        else:
            task_prd = normalize_prd_slug(raw_prd) if raw_prd else ""
            bare = raw_tid.split(":", 1)[-1]
        if task_prd:
            distinct_prds.add(task_prd)
        elif raw_tid:
            has_unqualified_prd = True
        parsed_tasks.append((status, raw_tid, task_prd, bare))

    target_prd = normalize_prd_slug(args.prd) if args.prd else None
    if target_prd is None:
        if len(distinct_prds) == 1 and not has_unqualified_prd:
            target_prd = next(iter(distinct_prds))
        elif len(distinct_prds) > 1 or has_unqualified_prd:
            return 1, {
                "ok": False,
                "mode": "carry",
                "error": "--prd PRD_ID is required when tracker tasks span multiple PRDs or omit prd_id",
            }

    finished_ids: set[str] = set()
    finished_bare: set[str] = set()
    for status, raw_tid, task_prd, bare in parsed_tasks:
        if status not in FINISHED_TASK_STATUSES:
            continue
        if ":" in raw_tid:
            finished_ids.add(raw_tid)
        if bare and task_prd:
            finished_ids.add(f"{task_prd}:{bare}")
            finished_ids.add(f"PRD-{task_prd}:{bare}")
        if bare and target_prd and task_prd == target_prd:
            finished_bare.add(bare)

    source_text = source_path.read_text(encoding="utf-8")
    carried_text, kept_count, dropped_count, cross_prd_deps = rewrite_prd_carrying_unfinished(
        source_text, finished_ids, finished_bare, target_prd=target_prd
    )

    if cross_prd_deps and not getattr(args, "allow_cross_prd_deps", False):
        dep_prds = sorted({dep_prd for _tid, _raw_dep, dep_prd in cross_prd_deps})
        details = ", ".join(f"{tid} -> {raw_dep}" for tid, raw_dep, _prd in cross_prd_deps)
        return 1, {
            "ok": False,
            "mode": "carry",
            "error": (
                f"unfinished cross-PRD task dependencies found ({details}); "
                f"move cross-PRD prerequisites to `**Depends on PRDs:** {', '.join(dep_prds)}` "
                f"(or re-run with --allow-cross-prd-deps to preserve them verbatim)"
            ),
            "cross_prd_dependencies": [
                {"task_id": tid, "dependency": raw_dep, "prd_id": dep_prd}
                for tid, raw_dep, dep_prd in cross_prd_deps
            ],
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    # Atomic exclusive creation via temp file + hard link (never overwrites existing file or symlink).
    fd, tmp_name = tempfile.mkstemp(prefix=".cutover-carry-", suffix=".tmp", dir=str(out_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(carried_text)
        os.chmod(tmp_name, 0o644)
        os.link(tmp_name, dest_path)
    except FileExistsError:
        return 1, {
            "ok": False,
            "mode": "carry",
            "error": f"destination already exists and will not be overwritten: {dest_path}",
        }
    except OSError as exc:
        return 1, {"ok": False, "mode": "carry", "error": f"failed writing {dest_path}: {exc}"}
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass

    return 0, {
        "ok": True,
        "mode": "carry",
        "source": str(source_path),
        "output": str(dest_path),
        "kept_tasks": kept_count,
        "dropped_tasks": dropped_count,
    }


def format_human_report(payload: dict[str, Any]) -> str:
    """Format a concise human-readable report for any mode."""
    mode = payload.get("mode", "unknown")
    lines = [f"cutover_check [{mode}]: {'OK' if payload.get('ok') else 'FAILED'}"]
    if mode == "gaps":
        for err in payload.get("errors", []):
            lines.append(f"  ERROR: {err['reason'] if isinstance(err, dict) else err}")
        if payload.get("ok"):
            lines.append(f"  Verified {payload.get('total_findings', 0)} gap findings.")
    elif mode == "machine":
        v = payload["versions"]
        lines.append(f"  python anvil: {v['python_anvil']['version'] or 'not installed'}")
        lines.append(f"  anvil-rs:     {v['anvil_rs']['version'] or 'not installed'}")
        web = payload["web_service"]
        lines.append(
            f"  web service:  {web.get('host')}:{web.get('port')} listening={web.get('listening')} kind={web.get('kind')}"
        )
        for a in payload["agents"]:
            lines.append(
                f"  agent {a['agent']}: python={a['python_anvil_present']} rust={a['rust_anvil_present']}"
            )
        lines.append(
            f"  projects with claims/open tasks: {len(payload['projects_with_claims_or_open_tasks'])}"
        )
    elif mode == "project":
        if "error" in payload:
            lines.append(f"  ERROR: {payload['error']}")
        else:
            lines.append(f"  project: {payload['project']}")
            lines.append(f"  status:  {payload['status']}")
            for claim in payload.get("active_claims", []):
                lines.append(
                    f"  ACTIVE CLAIM: {claim['claim_id']} on {claim['task_id']} (holder={claim['holder']})"
                )
    elif mode == "retired":
        lines.append(f"  remaining binaries: {payload['remaining_binaries']}")
        lines.append(f"  remaining plugins:  {payload['remaining_plugins']}")
        lines.append(f"  remaining services: {payload['remaining_services']}")
    elif mode == "carry":
        if "error" in payload:
            lines.append(f"  ERROR: {payload['error']}")
        else:
            lines.append(
                f"  wrote {payload['output']} (kept {payload['kept_tasks']}, dropped {payload['dropped_tasks']})"
            )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only Anvil -> Anvil-RS cutover verification and PRD carry-over helper."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--gaps", metavar="FILE", help="Validate an R001 gap register checklist.")
    mode.add_argument("--machine", action="store_true", help="Report machine readiness.")
    mode.add_argument("--project", metavar="PATH", help="Classify one project (ready/moved/incomplete).")
    mode.add_argument("--retired", action="store_true", help="Report remaining Python Anvil artifacts.")
    mode.add_argument("--carry", metavar="PRD", help="Write carried-over PRD Markdown into --out.")

    parser.add_argument("--out", metavar="DIR", help="Output directory for --carry.")
    parser.add_argument("--prd", metavar="PRD_ID", help="Optional PRD ID filter for --carry.")
    parser.add_argument(
        "--allow-cross-prd-deps",
        action="store_true",
        help="Preserve unfinished cross-PRD task dependencies verbatim during --carry instead of failing closed.",
    )
    parser.add_argument("--tasks-json", metavar="FILE", help="Optional JSON task list override for --carry.")
    parser.add_argument("--tracker-cmd", default=os.environ.get("ANVIL_TRACKER_CMD", "anvil"))
    parser.add_argument("--rust-cmd", default=os.environ.get("ANVIL_RS_CMD", "anvil-rs"))
    parser.add_argument("--cargo-cmd", default=os.environ.get("ANVIL_CARGO_CMD", "cargo"))
    parser.add_argument("--repo-root", default=".", help="Repository root for cargo/tracker commands.")
    parser.add_argument("--home", default=str(Path.home()), help="Home directory for agent/state inspection.")
    parser.add_argument(
        "--rust-home",
        default=None,
        help="Optional Rust Anvil home directory (overrides ANVIL_RS_HOME and <home>/.anvil-rs).",
    )
    parser.add_argument("--web-host", default="127.0.0.1", help="Web service loopback host.")
    parser.add_argument("--web-port", type=int, default=8780, help="Web service port.")
    parser.add_argument("--services-json", metavar="FILE", help="Optional fixture web-service JSON.")
    parser.add_argument("--project-dir", action="append", default=[], help="Project path to include in --machine.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.gaps:
        code, payload = check_gaps(args)
    elif args.machine:
        code, payload = check_machine(args)
    elif args.project:
        code, payload = check_project(args)
    elif args.retired:
        code, payload = check_retired(args)
    elif args.carry:
        code, payload = carry_prd(args)
    else:
        parser.error("select one mode")
        return 2

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(format_human_report(payload))
    return code


if __name__ == "__main__":
    sys.exit(main())
