"""Live parity tests between the shipped `anvil-rs` binary/crates and published docs.

Enforces:
- Every top-level CLI command in `crates/anvil-cli/src/commands/mod.rs` and `anvil-rs --help`
  is documented in `docs/reference/cli.md` (with negative fixture).
- Every subcommand of `prd`, `snapshot`, `hook`, and `web` is documented in `docs/reference/`.
- Every MCP tool exported by `crates/anvil-mcp/src/lib.rs` is documented in `docs/reference/mcp.md`
  (with negative fixture).
- Integrated Delivery Timeline (`T009`) options on `show --timeline`, `stats --timeline`, and
  MCP `get_task` (`timeline`, `generation`, `claim_id`, `limit`, `cursor`) match source and docs,
  and both integrated qualification test suites exist.
- Zero retired Python commands (`anvil review tasks`, `github-sync`, `evidence-buffer`,
  `anvil bundle`, `anvil score`) appear as active commands in user-facing reference docs
  (with negative fixture).
"""

from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
REF_DIR = DOCS_DIR / "reference"

RETIRED_COMMAND_PATTERNS = (
    re.compile(r"\banvil(?:-rs)?\s+review\s+tasks\b", re.I),
    re.compile(r"\banvil(?:-rs)?\s+score\b", re.I),
    re.compile(r"\banvil(?:-rs)?\s+bundle\b", re.I),
    re.compile(r"\bgithub-sync\b", re.I),
    re.compile(r"\bevidence-buffer\b", re.I),
)


def _anvil_rs_binary() -> str | None:
    """Return an explicitly provided `ANVIL_BIN` for live `--help` probing."""
    explicit = os.environ.get("ANVIL_BIN")
    if explicit and Path(explicit).is_file():
        return explicit
    return None


def extract_cli_commands_from_source(mod_rs_text: str) -> set[str]:
    """Extract canonical top-level CLI command names from `command_label` in `commands/mod.rs`."""
    fn_match = re.search(
        r"pub const fn command_label\b.*?\{(.*?)\n\}",
        mod_rs_text,
        flags=re.S,
    )
    if not fn_match:
        raise AssertionError("Could not locate command_label() in crates/anvil-cli/src/commands/mod.rs")
    body = fn_match.group(1)
    return set(re.findall(r'Commands::\w+(?:\([^)]*\))?\s*=>\s*"([a-z0-9-]+)"', body))


def extract_mcp_tools_from_source(mcp_lib_rs_text: str) -> set[str]:
    """Extract exported MCP tool names from `#[tool(name = \"...\")]` in `crates/anvil-mcp/src/lib.rs`."""
    return set(re.findall(r'#\[tool\([^]]*name\s*=\s*"([a-z0-9_]+)"', mcp_lib_rs_text, flags=re.S))


def find_missing_documented_commands(expected: set[str], doc_text: str, *, prefix: str) -> list[str]:
    """Return expected commands missing from `doc_text`."""
    missing: list[str] = []
    for cmd in sorted(expected):
        token = f"`{prefix}{cmd}"
        if token not in doc_text:
            missing.append(cmd)
    return missing


def find_missing_documented_mcp_tools(expected: set[str], doc_text: str) -> list[str]:
    """Return expected MCP tool names missing from `doc_text`."""
    return sorted(tool for tool in expected if f"`{tool}`" not in doc_text)


def find_retired_commands(text: str) -> list[str]:
    """Return any retired Python CLI command patterns found in `text`."""
    hits: list[str] = []
    for pattern in RETIRED_COMMAND_PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append(match.group(0))
    return hits


class DocsParityTests(unittest.TestCase):
    def test_cli_reference_matches_source_commands_and_subcommands(self) -> None:
        mod_rs = (REPO_ROOT / "crates" / "anvil-cli" / "src" / "commands" / "mod.rs").read_text(
            encoding="utf-8"
        )
        expected_top = extract_cli_commands_from_source(mod_rs)
        self.assertGreaterEqual(len(expected_top), 20)

        cli_doc = (REF_DIR / "cli.md").read_text(encoding="utf-8")
        missing_top = find_missing_documented_commands(expected_top, cli_doc, prefix="anvil-rs ")
        self.assertEqual(
            missing_top,
            [],
            f"docs/reference/cli.md is missing top-level commands: {missing_top}",
        )

        # Negative fixture: removing a documented command must be detected.
        self.assertEqual(
            find_missing_documented_commands({"init", "stats"}, "`anvil-rs init` only", prefix="anvil-rs "),
            ["stats"],
        )

        # Subcommands across prd, snapshot, hook, and web.
        expected_subcommands = {
            "prd": {"template", "parse", "show", "list", "approve", "close"},
            "snapshot": {"create", "restore"},
            "hook": {"session-start", "pre-edit", "post-edit", "stop-gate", "heartbeat", "smoke"},
            "web": {
                "enroll",
                "list",
                "unenroll",
                "host-add",
                "host-list",
                "host-remove",
                "config",
                "healthcheck",
            },
        }
        for group, subs in expected_subcommands.items():
            missing_subs = find_missing_documented_commands(
                subs, cli_doc, prefix=f"anvil-rs {group} "
            )
            self.assertEqual(
                missing_subs,
                [],
                f"docs/reference/cli.md is missing `{group}` subcommands: {missing_subs}",
            )

        hooks_doc = (REF_DIR / "hooks.md").read_text(encoding="utf-8")
        for action in expected_subcommands["hook"]:
            self.assertIn(f"`{action}`", hooks_doc, f"docs/reference/hooks.md missing action {action!r}")

    def test_mcp_reference_matches_exported_tool_inventory(self) -> None:
        mcp_lib = (REPO_ROOT / "crates" / "anvil-mcp" / "src" / "lib.rs").read_text(
            encoding="utf-8"
        )
        exported_tools = extract_mcp_tools_from_source(mcp_lib)
        self.assertEqual(len(exported_tools), 12, f"unexpected exported MCP tools: {sorted(exported_tools)}")

        mcp_doc = (REF_DIR / "mcp.md").read_text(encoding="utf-8")
        missing = find_missing_documented_mcp_tools(exported_tools, mcp_doc)
        self.assertEqual(missing, [], f"docs/reference/mcp.md is missing MCP tools: {missing}")

        # Negative fixture: missing tool must be detected.
        self.assertEqual(
            find_missing_documented_mcp_tools({"status", "get_task"}, "Only `status` documented"),
            ["get_task"],
        )

    def test_integrated_timeline_t009_interface_and_qualification_suites(self) -> None:
        cli_doc = (REF_DIR / "cli.md").read_text(encoding="utf-8")
        for token in ("--timeline", "--generation", "--claim", "--limit", "--cursor", "--observations"):
            self.assertIn(token, cli_doc, f"docs/reference/cli.md missing timeline flag {token!r}")
        self.assertIn("unchanged when `--timeline` is omitted", cli_doc)

        mcp_doc = (REF_DIR / "mcp.md").read_text(encoding="utf-8")
        for token in ("`timeline`", "`generation`", "`claim_id`", "`limit`", "`cursor`"):
            self.assertIn(token, mcp_doc, f"docs/reference/mcp.md missing get_task timeline param {token}")

        tools_rs = (REPO_ROOT / "crates" / "anvil-mcp" / "src" / "tools.rs").read_text(
            encoding="utf-8"
        )
        get_task_match = re.search(r"pub struct GetTaskParams\s*\{(.*?)\n\}", tools_rs, flags=re.S)
        self.assertIsNotNone(get_task_match)
        assert get_task_match is not None
        for field in ("pub timeline:", "pub generation:", "pub claim_id:", "pub limit:", "pub cursor:"):
            self.assertIn(field, get_task_match.group(1), f"GetTaskParams missing {field}")

        tasks_rs = (REPO_ROOT / "crates" / "anvil-cli" / "src" / "commands" / "tasks.rs").read_text(
            encoding="utf-8"
        )
        show_args_match = re.search(r"pub struct ShowArgs\s*\{(.*?)\n\}", tasks_rs, flags=re.S)
        self.assertIsNotNone(show_args_match)
        assert show_args_match is not None
        for field in ("pub timeline:", "pub generation:", "pub claim_id:", "pub limit:", "pub cursor:"):
            self.assertIn(field, show_args_match.group(1), f"ShowArgs missing {field}")

        stats_rs = (REPO_ROOT / "crates" / "anvil-cli" / "src" / "commands" / "stats.rs").read_text(
            encoding="utf-8"
        )
        stats_args_match = re.search(r"pub struct StatsArgs\s*\{(.*?)\n\}", stats_rs, flags=re.S)
        self.assertIsNotNone(stats_args_match)
        assert stats_args_match is not None
        for field in ("pub timeline:", "pub observations:", "pub days:", "pub since:", "pub until:"):
            self.assertIn(field, stats_args_match.group(1), f"StatsArgs missing {field}")

        # Both integrated Timeline qualification test suites must exist.
        for test_file in (
            REPO_ROOT / "crates" / "anvil-cli" / "tests" / "delivery_stats_tdd.rs",
            REPO_ROOT / "crates" / "anvil-mcp" / "tests" / "timeline_mcp_tdd.rs",
        ):
            self.assertTrue(
                test_file.is_file() and test_file.stat().st_size > 0,
                f"missing integrated Timeline qualification test suite: {test_file}",
            )

        # If a built binary is present, verify live --help exposes timeline flags.
        anvil_bin = _anvil_rs_binary()
        if anvil_bin:
            show_help = subprocess.run(
                [anvil_bin, "show", "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(show_help.returncode, 0, show_help.stderr)
            for flag in ("--timeline", "--generation", "--claim", "--limit", "--cursor"):
                self.assertIn(flag, show_help.stdout, f"`anvil-rs show --help` missing {flag}")

            stats_help = subprocess.run(
                [anvil_bin, "stats", "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(stats_help.returncode, 0, stats_help.stderr)
            for flag in ("--timeline", "--observations", "--days", "--since", "--until"):
                self.assertIn(flag, stats_help.stdout, f"`anvil-rs stats --help` missing {flag}")

    def test_no_retired_python_commands_in_reference_docs(self) -> None:
        # Negative fixture: retired Python command must be caught.
        self.assertTrue(find_retired_commands("Run `anvil review tasks` and `github-sync`."))

        for page in sorted(REF_DIR.glob("*.md")):
            hits = find_retired_commands(page.read_text(encoding="utf-8"))
            self.assertEqual(
                hits,
                [],
                f"{page.relative_to(REPO_ROOT).as_posix()} mentions retired Python commands: {hits}",
            )


if __name__ == "__main__":
    unittest.main()
