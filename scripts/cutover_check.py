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
from contextlib import suppress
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

TASK_REFERENCE = r"(?:PRD-)?([A-Za-z0-9][A-Za-z0-9._-]{0,59}):(T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})"
PRD_QUALIFIED_TASK_RE = re.compile(f"^{TASK_REFERENCE}$")
SPACE_QUALIFIED_TASK_RE = re.compile(
    r"^`?(?:PRD-)?([A-Za-z0-9][A-Za-z0-9._-]{0,59})`?\s+`?(T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})`?$"
)
BARE_TASK_RE = re.compile(r"^(T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})$")
SECTION_RE = re.compile(r"^ {0,3}##(?:[ \t]+(.*))?$")
TASK_HEADING_RE = re.compile(
    r"^ {0,3}###[ \t]+((?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}:)?T[0-9]{3,9}(?:\.[0-9]{1,4}){0,4})\b"
)
FENCE_RE = re.compile(r"^(?:`{3,}(?=[^`]*$)|~{3,})")
RAW_BLOCK_RE = re.compile(r"^ {0,3}<(pre|script|style|textarea)(?=[ \t>]|$)", re.IGNORECASE)
LIST_ITEM_RE = re.compile(r"^( {0,3}(?:[-+*]|([0-9]{1,9})[.)]))( +|$)")
# Only block starters interrupt a lazy paragraph. Inline tags and hashtags do not.
BLOCK_START_RE = re.compile(
    r"#{1,6}(?: |$)|<\?|<!(?:--|[a-z]|\[CDATA\[)|</?(?:pre|script|style|textarea|address|article|aside|base|basefont|"
    r"blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|"
    r"figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|"
    r"menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|"
    r"th|thead|title|tr|track|ul)(?= |/?>|$)",
    re.IGNORECASE,
)
THEMATIC_BREAK_RE = re.compile(r" {0,3}([*_-])(?: *\1){2,} *")
CODE_OR_COMMENT_RE = re.compile(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)|<!--.*?(?:-->|$)")
BOLD_DEPS_RE = re.compile(r"^(\s*)\*\*Dependencies(?::\*\*|\*\*:)(.*)$", re.IGNORECASE)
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


def parse_task(task: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return the status, original task ID, normalized PRD and bare task number."""
    status = str(task.get("status") or "").strip().lower()
    task_id = str(task.get("task_id") or task.get("id") or "").strip()
    if qualified := PRD_QUALIFIED_TASK_RE.match(task_id):
        return status, task_id, normalize_prd_slug(qualified.group(1)), qualified.group(2)
    prd = str(task.get("prd_id") or task.get("prd") or "")
    return status, task_id, normalize_prd_slug(prd), task_id.split(":", 1)[-1]


def build_qualified_task_map(tasks: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    """Never match a finished task from another PRD by its bare number."""
    return {
        (prd, bare): status
        for status, _, prd, bare in map(parse_task, tasks)
        if prd and bare
    }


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
            if name in {"answer", "answer/timing", "disposition", "decision"} and "answer" not in col_map:
                col_map["answer"] = idx
            elif name in {"where", "ref", "reference", "task"} and "where" not in col_map:
                col_map["where"] = idx
            elif name in {"when", "timing"} and "when" not in col_map:
                col_map["when"] = idx
        return col_map, False
    return None, False


def _classify_gap_entry(answer: str, timing: str) -> tuple[bool, bool]:
    """Return `(is_before_cutover, is_fix)` strictly from answer & timing."""
    answer_lower = answer.strip().lower()
    combined = f"{answer_lower} {timing.strip().lower()}"
    if answer_lower in OPEN_ANSWER_TOKENS or re.search(r"after[ -]cutover", combined):
        return False, False
    before = bool(re.search(r"before[ -]cutover", combined))
    fix = "already fixed" not in answer_lower and bool(re.search(r"\bfix(?:ed)?\b", answer_lower))
    return before, fix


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

            finding_id = parts[0].lstrip("-* ").strip().strip("`")
            if active_columns is not None:
                cells = {key: parts[i] for key, i in active_columns.items() if i < len(parts)}
                answer = cells.get("answer", "").strip("`")
                timing = cells.get("when", "").strip("`")
                ref = cells.get("where", "")
            else:
                answer = parts[1].strip("`") if len(parts) > 1 else ""
                timing = parts[2].strip("`") if len(parts) > 2 else ""
                ref = parts[3] if len(parts) > 3 else ""
                # Headerless three-column rows combine the answer and timing.
                if len(parts) == 3:
                    ref, timing = timing, ""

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


def check_gap_task(entry: dict[str, Any], tasks: dict[tuple[str, str], str]) -> str | None:
    """A pre-cutover finding must name a finished task in the specified PRD."""
    reference = normalize_task_reference(entry["reference"])
    if not reference:
        # A task reference may also appear in the timing or answer.
        embedded = re.search(TASK_REFERENCE, f"{entry['timing'].strip()} {entry['answer'].strip()}")
        if embedded:
            reference = embedded.group()
    qualified = PRD_QUALIFIED_TASK_RE.match(reference)
    if not qualified:
        if BARE_TASK_RE.match(reference):
            return f"bare task ID `{reference}` is not PRD-qualified; specify `<prd>:{reference}`"
        return f"'before cutover' finding requires a PRD-qualified task ID (`<prd>:Txxx`), got {reference!r}"

    prd = normalize_prd_slug(qualified.group(1))
    task = qualified.group(2)
    status = tasks.get((prd, task))
    if status is None:
        return f"required task `{prd}:{task}` not found in tracker"
    if status not in FINISHED_TASK_STATUSES:
        return f"required task `{prd}:{task}` is unfinished (status={status!r})"
    return None


def check_gap_test(finding: str, tests: list[str], cargo: list[str], root: Path) -> str | None:
    prefix = f"gap_{normalize_finding_id(finding)}_"
    if not matching_gap_tests(tests, finding):
        return f"missing matching `{prefix}` test in `cargo test --workspace -- --list`"
    passed, detail = run_gap_test_filter(cargo, root, prefix)
    return None if passed else detail


def check_gaps(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Discover tracker status and Cargo tests once, only when the register needs them."""
    path = Path(args.gaps)
    report = {"mode": "gaps", "file": str(path)}
    if not path.is_file():
        return 1, {**report, "ok": False, "errors": [f"checklist not found: {path}"]}

    findings = [
        (entry, *_classify_gap_entry(entry["answer"], entry["timing"]))
        for entry in parse_gap_checklist(path)
    ]
    if not findings:
        empty = {"line": 0, "finding_id": "", "reason": "checklist contains zero findings"}
        return 1, {**report, "ok": False, "checked": [], "errors": [empty]}

    root = Path(args.repo_root)
    tracker_error = cargo_error = None
    tasks: dict[tuple[str, str], str] = {}
    tests: list[str] = []
    cargo: list[str] = []
    if any(before for _, before, _ in findings):
        records, tracker_error = extract_tracker_tasks(split_command_arg(args.tracker_cmd), cwd=root)
        tasks = build_qualified_task_map(records)

    if any(fix for _, _, fix in findings):
        cargo = split_command_arg(args.cargo_cmd)
        tests, cargo_error = discover_cargo_tests(cargo, root)
        if not cargo_error and not any(test.rsplit("::", 1)[-1].startswith("gap_") for test in tests):
            cargo_error = "zero `gap_` tests discovered via `cargo test --workspace -- --list`"

    checked, errors = [], []
    for entry, before, fix in findings:
        finding = {"line": entry["line"], "finding_id": entry["finding_id"]}
        answer = entry["answer"].strip()
        reasons = []
        if answer.lower() in OPEN_ANSWER_TOKENS:
            reasons.append(f"answer is omitted or still open ({answer!r})")
        if before and (reason := tracker_error or check_gap_task(entry, tasks)):
            reasons.append(reason)
        if fix and (reason := cargo_error or check_gap_test(entry["finding_id"], tests, cargo, root)):
            reasons.append(reason)
        for reason in reasons:
            detail = f"line {entry['line']} ({entry['finding_id']}): {reason}"
            errors.append({**finding, "reason": detail})
        checked.append({**finding, "answer": answer, "ok": not reasons})

    return (1 if errors else 0), {
        **report,
        "ok": not errors,
        "total_findings": len(findings),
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


def split_comments(text: str) -> tuple[str, list[str]]:
    """Leave literal comment markers inside matching backtick runs alone."""
    comments = []

    def extract(match: re.Match[str]) -> str:
        if match[1]:
            return match[0]
        comments.append(match[0])
        return ""

    if "<!--" in text:
        text = CODE_OR_COMMENT_RE.sub(extract, text)
    return text, comments


def dependency_tokens(value: str, lines: list[str], start: int, comments: list[str]) -> tuple[list[str], int]:
    """Read an inline list or one dependency per bullet, preserving trailing blank lines."""
    if value.strip():
        return [item.strip() for item in value.split(",")], start

    tokens = []
    end = start
    for index in range(start, len(lines)):
        if not lines[index].strip():
            continue
        bullet = BULLET_RE.match(lines[index].rstrip("\r\n"))
        if not bullet:
            break
        item, notes = split_comments(bullet.group(2))
        item = item.strip()
        task = item.strip("`")
        if not (BARE_TASK_RE.fullmatch(task) or PRD_QUALIFIED_TASK_RE.fullmatch(task) or task.lower() == "none"):
            break
        tokens.append(item)
        comments.extend(notes)
        end = index + 1
        if notes and not notes[-1].endswith("-->"):
            break
    return tokens, end


def kept_dependencies(
    tokens: list[str],
    finished_ids: set[str],
    finished_bare: set[str],
    target_prd: str | None,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Keep dependency order, deduplicate normalized IDs and report cross-PRD references."""
    dependencies = []
    cross_prd = []
    for dependency in tokens:
        bare = dependency.strip("`")
        if not bare or bare.lower() == "none" or is_task_finished(bare, finished_ids, finished_bare):
            continue
        if ":" in bare:
            prefix, number = bare.split(":", 1)
            prd = normalize_prd_slug(prefix)
            if target_prd and prd == target_prd:
                dependency = number
            else:
                cross_prd.append((bare, prd))
        dependencies.append(dependency)
    return list(dict.fromkeys(dependencies)), cross_prd


def _starts_paragraph(content: str) -> bool:
    return bool(content and not (
        BLOCK_START_RE.match(content) or THEMATIC_BREAK_RE.fullmatch(content) or FENCE_RE.match(content)
    ))


class _CarryList:
    """Track the outer item only. Its indented children are all literal for carry."""

    def __init__(self) -> None:
        self.indent = 0
        self.empty = False
        self.paragraph = False
        self.raw_end = ""

    def _item_line(self, text: str) -> None:
        # Each list marker consumes one required space. Four more begin
        # indented code, even inside nested quotes or list items.
        if not self.raw_end:
            text = re.sub(r"^(?: {0,3}(?:> ?|(?:[-+*]|[0-9]{1,9}[.)])(?: |$)))+", "", text)
            if text.startswith("    "):
                self.paragraph = False
                return
            text = text.lstrip(" ")
            if tag := RAW_BLOCK_RE.match(text):
                self.raw_end = f"</{tag[1].lower()}>"
        self.paragraph = not self.raw_end and _starts_paragraph(text)
        if self.raw_end and self.raw_end in text.lower():
            self.raw_end = ""

    def contains(self, line: str, indent: int) -> bool:
        text = line[indent:]
        if not text:
            if self.empty:
                self.indent = 0
            self.paragraph = False
            return False
        # Four extra columns are code or continuation text. They cannot
        # start a new block or interrupt an existing paragraph.
        if self.indent and indent >= self.indent:
            self.empty = False
            if self.raw_end or indent - self.indent < 4:
                self._item_line(text)
            return True
        self.raw_end = ""
        if indent >= 4:
            if not self.paragraph:
                self.indent = 0
            return False
        # A dedented quote starts a new block. Inside an item, quoted
        # prose can still have lazy continuations belonging to that item.
        underline = self.paragraph and not self.indent and re.fullmatch(r"(?:=+|-+) *", text)
        if text.startswith(">") or underline or not _starts_paragraph(text):
            self.indent = 0
            self.paragraph = False
            return False
        if marker := LIST_ITEM_RE.match(line):
            empty = marker.end() == len(line)
            # A sibling marker sets a new content column even when numbered above one.
            # Only nonempty bullets or an ordered item numbered one can interrupt prose.
            if self.paragraph and not self.indent and (empty or int(marker[2] or 1) != 1):
                return False
            padding = len(marker[3])
            self.indent = len(marker[1]) + (padding if not empty and 1 <= padding <= 4 else 1)
            self.empty = empty
            self._item_line(text)
            return True
        # An unindented paragraph continuation can still have indented children.
        if not self.paragraph:
            self.indent = 0
        self.paragraph = True
        return False


def rewrite_prd_carrying_unfinished(
    markdown: str,
    finished_ids: set[str],
    finished_bare: set[str],
    target_prd: str | None = None,
) -> tuple[str, int, int, list[tuple[str, str, str]]]:
    """Filter real task headings and dependencies in the first Tasks section."""
    lines = markdown.splitlines(keepends=True)
    output: list[str] = []
    cross_prd_deps: list[tuple[str, str, str]] = []
    kept = dropped = 0
    in_tasks = False
    in_comment = False
    fence = ""
    nested_fence = False
    raw_end = ""
    list_context = _CarryList()
    task_id = ""
    keep_block = True
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        body = line.rstrip("\r\n")
        newline = line[len(body):]
        heading = "" if in_comment else body
        prefix = ""
        expanded = heading.expandtabs(4)
        stripped = expanded.lstrip()
        indent = len(expanded) - len(stripped)
        indented = indent >= 4
        # A list item can have a deeper fence, but it cannot hide the next root heading.
        if nested_fence and not indented and stripped.startswith("#"):
            fence = ""
        if fence:
            if (nested_fence or not indented) and stripped.startswith(fence) and not stripped.lstrip(fence[0]).strip():
                fence = ""
            heading = body = ""
        elif not raw_end and not in_comment and list_context.contains(expanded, indent):
            heading = body = ""
        elif raw_end or (tag := RAW_BLOCK_RE.match(heading)):
            raw_end = raw_end or f"</{tag[1].lower()}>"
            if raw_end in heading.lower():
                raw_end = ""
            heading = body = ""
        elif opening := FENCE_RE.match(stripped):
            fence = opening.group()
            nested_fence = indented
            heading = body = ""
        elif in_comment:
            # A field can start after the end of a multiline comment.
            before, close, body = body.partition("-->")
            prefix = before + close
            in_comment = not close

        body, comments = split_comments(body)

        if section := SECTION_RE.match(heading):
            if in_tasks:
                output.extend(lines[index - 1 :])
                break
            title = (section.group(1) or "").rstrip().lower()
            in_tasks = re.fullmatch(r"tasks(?:[ \t]+#+)?", title) is not None
        elif in_tasks and (task := TASK_HEADING_RE.match(heading)):
            task_id = task.group(1)
            keep_block = not is_task_finished(task_id, finished_ids, finished_bare)
            if keep_block:
                kept += 1
            else:
                dropped += 1
        elif keep_block and task_id and (field := BOLD_DEPS_RE.match(body)):
            # anvil-core parses inline comma-separated dependencies only.
            start = index
            tokens, index = dependency_tokens(field.group(2), lines, index, comments)
            dependencies, cross_prd = kept_dependencies(tokens, finished_ids, finished_bare, target_prd)
            cross_prd_deps.extend((task_id, dep, prd) for dep, prd in cross_prd)
            if start != index or dependencies != tokens:
                value = f"{field.group(1)}**Dependencies:** {', '.join(dependencies)}" if dependencies else ""
                line = prefix + " ".join(filter(None, [value, *comments]))
                if line:
                    line += newline

        if comments:
            in_comment = not comments[-1].endswith("-->")
        if keep_block:
            output.append(line)

    return "".join(output), kept, dropped, cross_prd_deps


def carry_prd(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Write a carried-over PRD Markdown file with unfinished tasks only into `--out`."""
    source_path = Path(args.carry)
    if not source_path.is_file():
        return 1, {"ok": False, "mode": "carry", "error": f"source PRD not found: {source_path}"}
    if not args.out:
        return 1, {"ok": False, "mode": "carry", "error": "--out DIR is required with --carry"}

    out_dir = Path(args.out)
    dest_path = out_dir / source_path.name
    already_exists = {
        "ok": False,
        "mode": "carry",
        "error": f"destination already exists and will not be overwritten: {dest_path}",
    }
    if dest_path.exists() or dest_path.is_symlink():
        return 1, already_exists

    if args.tasks_json:
        try:
            raw_tasks = json.loads(Path(args.tasks_json).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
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

    parsed_tasks = list(map(parse_task, tasks))
    distinct_prds = {prd for _, _, prd, _ in parsed_tasks if prd}
    has_unqualified_prd = any(task_id and not prd for _, task_id, prd, _ in parsed_tasks)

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

    try:
        # Keep original line endings outside rewritten dependency fields.
        source_text = source_path.read_bytes().decode("utf-8")
    except (OSError, UnicodeError) as exc:
        return 1, {"ok": False, "mode": "carry", "error": f"failed reading source PRD: {exc}"}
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

    # Hard-link a complete temporary file so a concurrent creator cannot be overwritten.
    temporary = None
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=out_dir, prefix=".cutover-carry-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(carried_text.encode("utf-8"))
        temporary.chmod(0o644)
        try:
            os.link(temporary, dest_path)
        except FileExistsError:
            return 1, already_exists
    except OSError as exc:
        return 1, {"ok": False, "mode": "carry", "error": f"failed writing {dest_path}: {exc}"}
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink()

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
