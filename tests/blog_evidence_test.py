"""Evidence verification gate for the Python-to-Rust conversion blog post and brief.

Verifies that every numeric benchmark, architectural count, and cutover figure
cited in `docs/blog/rewriting-anvil-in-rust.md`, `docs/concepts/why-rust.md`,
and `docs/evidence/rust-conversion-brief.md` matches tracked repository sources
(`Cargo.toml`, `crates/anvil-mcp/src/lib.rs`, `crates/anvil-cli/tests/large_log_tdd.rs`,
`crates/anvil-server/tests/snapshot_perf_tdd.rs`, `crates/anvil-store/tests/support/large_log.rs`,
`docs/proof.md`, `docs/proof-cases.md`,
`docs/container-deployment.md`, and `docs/cutover-trial.json`), with negative
fixtures rejecting ungrounded metrics or missing citations.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
BLOG_PATH = DOCS_DIR / "blog" / "rewriting-anvil-in-rust.md"
BRIEF_PATH = DOCS_DIR / "evidence" / "rust-conversion-brief.md"
WHY_RUST_PATH = DOCS_DIR / "concepts" / "why-rust.md"

PRIVATE_LEAK_RE = re.compile(r"/home/|/Users/|\b100\.64\.\d+\.\d+\b|\.ts\.net\b|\blocalhost\b|\bkoli-?0\b", re.I)


def verify_metric_tokens(doc_text: str, required_tokens: tuple[str, ...]) -> list[str]:
    """Return any required verified metric tokens missing from `doc_text`."""
    return [tok for tok in required_tokens if tok not in doc_text]


def verify_evidence_citations(brief_text: str, repo_root: Path) -> list[str]:
    """Return any backticked repo file citations in `brief_text` that do not exist."""
    cited = set(
        re.findall(
            r"`((?:Cargo\.toml|\.github/workflows/[a-zA-Z0-9._-]+|crates/[a-zA-Z0-9._/-]+\.rs|docs/[a-zA-Z0-9._/-]+\.(?:md|json)))`",
            brief_text,
        )
    )
    return sorted(path for path in cited if not (repo_root / path).is_file())


class BlogEvidenceTests(unittest.TestCase):
    def test_workspace_and_mcp_counts_match_source(self) -> None:
        cargo = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        crate_count = len(cargo["workspace"]["members"])
        edition = cargo["workspace"]["package"]["edition"]
        msrv = cargo["workspace"]["package"]["rust-version"]
        license_str = cargo["workspace"]["package"]["license"]
        unsafe_policy = cargo["workspace"]["lints"]["rust"]["unsafe_code"]

        # 8 crates is the historical v0.5 cutover count preserved in docs/evidence/rust-conversion-brief.md.
        self.assertGreaterEqual(crate_count, 8)
        self.assertEqual(edition, "2024")
        self.assertEqual(msrv, "1.89")
        self.assertEqual(license_str, "MIT OR Apache-2.0")
        self.assertEqual(unsafe_policy, "forbid")

        mcp_lib = (REPO_ROOT / "crates" / "anvil-mcp" / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("pub const TOTAL_TOOL_COUNT: usize = 12;", mcp_lib)

        blog = BLOG_PATH.read_text(encoding="utf-8")
        brief = BRIEF_PATH.read_text(encoding="utf-8")

        for doc_name, text in (("blog", blog), ("brief", brief)):
            missing = verify_metric_tokens(
                text,
                ("Edition `2024`", "MSRV `1.89`", "MIT OR Apache-2.0", 'unsafe_code = "forbid"', "TOTAL_TOOL_COUNT = 12"),
            )
            self.assertEqual(missing, [], f"{doc_name} missing verified workspace/MCP tokens: {missing}")

        self.assertIn("`8` crates", brief)

    def test_performance_budgets_match_ci_and_rust_tests(self) -> None:
        crates = REPO_ROOT / "crates"
        fixture = "anvil-store/tests/support/large_log.rs"
        shared = (crates / fixture).read_text(encoding="utf-8")
        self.assertIn("pub const MIN_LARGE_LOG_EVENTS: u64 = 50_000;", shared)
        self.assertIn("if head_seq >= MIN_LARGE_LOG_EVENTS", shared)
        self.assertIn("require_min_event_count(log_lines, MIN_LARGE_LOG_EVENTS)", shared)

        cli = (crates / "anvil-cli/tests/large_log_tdd.rs").read_text(encoding="utf-8")
        server = (crates / "anvil-server/tests/snapshot_perf_tdd.rs").read_text(encoding="utf-8")
        for suite in (cli, server):
            self.assertIn(f'#[path = "../../{fixture}"]', suite)
            gate = suite.partition("fn large_log_50k_events_")[2].partition("\n}")[0]
            self.assertRegex(gate, r"(?m)^ +let .+ = seed_large_log\(\s*&store,")
        self.assertIn("const CLI_OP_BUDGET_MS: u64 = 250;", cli)
        self.assertIn("thousand_task_snapshot_returns_complete_board_state_under_50ms", server)

        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for marker in ("<10ms", "<20ms", "<50ms", "<1s"):
            self.assertIn(marker, ci_yml)

        for path in (BLOG_PATH, BRIEF_PATH, WHY_RUST_PATH):
            text = path.read_text(encoding="utf-8")
            missing = verify_metric_tokens(
                text,
                ("< 10 ms", "< 20 ms", "< 50 ms", "< 250 ms", "< 1,000 ms", "50,000"),
            )
            self.assertEqual(
                missing,
                [],
                f"{path.relative_to(REPO_ROOT).as_posix()} missing verified SLO metrics: {missing}",
            )

    def test_proof_container_and_cutover_trial_metrics_match_receipts(self) -> None:
        cutover = json.loads((DOCS_DIR / "cutover-trial.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cutover["agents"]), 4)
        self.assertTrue(all(a["tasks_done"] == 2 and a["help_calls"] == 0 for a in cutover["agents"]))
        self.assertEqual(cutover["concurrent_trial"]["tasks_done"], 2)
        self.assertEqual(cutover["concurrent_trial"]["overlapping_claims"], 0)
        self.assertEqual(cutover["concurrent_trial"]["duplicate_completions"], 0)
        self.assertEqual(cutover["carry_trial"]["projects_expected"], 10)
        self.assertEqual(cutover["carry_trial"]["total_prds_tested"], 182)
        self.assertEqual(cutover["carry_trial"]["total_parse_passed"], 182)
        self.assertEqual(cutover["carry_trial"]["parse_failures"], 0)

        proof_cases = (DOCS_DIR / "proof-cases.md").read_text(encoding="utf-8")
        self.assertIn("twenty-two", proof_cases.lower())

        container_doc = (DOCS_DIR / "container-deployment.md").read_text(encoding="utf-8")
        for marker in ("<= 60 MiB", "<= 32 MiB", "<= 250 ms"):
            self.assertIn(marker, container_doc)

        blog_text = BLOG_PATH.read_text(encoding="utf-8")
        brief_text = BRIEF_PATH.read_text(encoding="utf-8")

        self.assertEqual(
            verify_metric_tokens(
                blog_text,
                ("`22` proof cases", "<= 60 MiB", "<= 32 MiB", "<= 250 ms", "`182` Markdown PRDs", "`10` repositories"),
            ),
            [],
        )
        self.assertEqual(
            verify_metric_tokens(
                brief_text,
                ("`22` cases", "<= 60 MiB", "<= 32 MiB", "<= 250 ms", "`182` PRDs tested", "`10` projects"),
            ),
            [],
        )

    def test_citations_exist_and_negative_fixtures_fail_closed(self) -> None:
        brief_text = BRIEF_PATH.read_text(encoding="utf-8")
        self.assertEqual(verify_evidence_citations(brief_text, REPO_ROOT), [])

        # Negative fixture 1: missing citation file must fail closed.
        self.assertEqual(
            verify_evidence_citations("Backed by `docs/nonexistent-receipt.json`.", REPO_ROOT),
            ["docs/nonexistent-receipt.json"],
        )

        # Negative fixture 2: ungrounded/missing metric token must fail closed.
        self.assertEqual(
            verify_metric_tokens("Only < 10 ms listed", ("< 10 ms", "< 250 ms")),
            ["< 250 ms"],
        )

    def test_blog_and_brief_are_public_safe(self) -> None:
        for path in (BLOG_PATH, BRIEF_PATH, WHY_RUST_PATH):
            text = path.read_text(encoding="utf-8")
            match = PRIVATE_LEAK_RE.search(text)
            self.assertIsNone(
                match,
                f"{path.relative_to(REPO_ROOT).as_posix()} leaked private token: {match.group(0) if match else ''}",
            )


if __name__ == "__main__":
    unittest.main()
