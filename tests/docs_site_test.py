"""Unit and hygiene tests for the Anvil State MkDocs Material site.

Enforces:
- `mkdocs build --strict` exits 0 with `validation.links.anchors: warn`
- `docs/requirements.txt` contains only `mkdocs>=1.6,<2` and `mkdocs-material>=9.5,<10`
- zero symlinks in site sources (with negative fixture)
- zero reserved origin-build files (`mkdocs.origin-build.yml`, `Dockerfile.website-mkdocs`)
- broken relative links fail `mkdocs build --strict` non-zero (negative fixture)
- zero private paths, hostnames, or `localhost` in site sources
- zero ASCII box-frame art and clean Markdown list spacing in published docs
- typography and grid-overflow CSS invariants in `anvil.css` and `home.css`
- search-ranking hook behavior in `scripts/mkdocs_hooks.py`
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"

EXPECTED_IMAGE_ASSETS = (
    "docs/img/logo.svg",
    "docs/img/favicon.png",
    "docs/img/hero-rust.webp",
    "docs/img/how-it-works.webp",
    "docs/img/architecture-crates.webp",
    "docs/img/social-card.jpg",
    "docs/img/web/01-workbench-dark.webp",
    "docs/img/web/02-workbench-light.webp",
    "docs/img/web/03-claims-conflicts.webp",
    "docs/img/web/04-event-frontier.webp",
)

RESERVED_ORIGIN_FILES = (
    "mkdocs.origin-build.yml",
    "Dockerfile.website-mkdocs",
)

PRIVATE_STRING_PATTERNS = (
    re.compile(r"/home/"),
    re.compile(r"/Users/"),
    re.compile(r"\b100\.64\.\d+\.\d+\b"),
    re.compile(r"\.ts\.net\b"),
    re.compile(r"\blocalhost\b"),
)

ASCII_BOX_ART_RE = re.compile(r"[┌┐┘╔╗╚╝═]|\+---+\+")
LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+\S")

FORBIDDEN_LEGACY_PHRASES = (
    "uv tool install anvil-state",
    "python-to-rust migration",
    "migrate from python anvil",
    "execution bundle",
    "evidence buffer",
    "github sync",
)


def _mkdocs_command() -> list[str]:
    """Return an executable command prefix that invokes `mkdocs`."""
    mkdocs_bin = shutil.which("mkdocs")
    if mkdocs_bin:
        return [mkdocs_bin]

    probe = subprocess.run(
        [sys.executable, "-c", "import mkdocs"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode == 0:
        return [sys.executable, "-m", "mkdocs"]

    uv_bin = shutil.which("uv")
    if uv_bin:
        return [
            uv_bin,
            "run",
            "--no-project",
            "--with",
            "mkdocs>=1.6,<2",
            "--with",
            "mkdocs-material>=9.5,<10",
            "mkdocs",
        ]

    raise RuntimeError(
        "mkdocs is not installed and uv is unavailable; install docs/requirements.txt"
    )


def _excluded_patterns(mkdocs_yml_text: str) -> list[str]:
    block = re.search(r"^exclude_docs: \|\n((?:  \S.*\n)+)", mkdocs_yml_text, flags=re.M)
    if not block:
        return []
    return [line.strip() for line in block.group(1).splitlines()]


def _is_excluded(src_uri: str, patterns: list[str]) -> bool:
    path = "/" + src_uri
    return any(
        path.startswith(pattern) if pattern.endswith("/") else path == pattern
        for pattern in patterns
    )


def _published_markdown_files(root: Path) -> list[Path]:
    mkdocs_yml = (root / "mkdocs.yml").read_text(encoding="utf-8")
    patterns = _excluded_patterns(mkdocs_yml)
    docs_dir = root / "docs"
    return sorted(
        page
        for page in docs_dir.rglob("*.md")
        if not _is_excluded(page.relative_to(docs_dir).as_posix(), patterns)
    )


def find_symlinks(root: Path, rel_paths: tuple[str, ...]) -> list[str]:
    """Return repo-relative paths of any symlinks under the given paths."""
    found: list[str] = []
    for rel in rel_paths:
        target = root / rel
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink():
            found.append(rel)
            continue
        if target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                current = Path(dirpath)
                for name in list(dirnames) + list(filenames):
                    candidate = current / name
                    if candidate.is_symlink():
                        found.append(candidate.relative_to(root).as_posix())
    return sorted(found)


def find_reserved_origin_files(root: Path) -> list[str]:
    """Return repo-relative paths of any forbidden origin-build files."""
    found: list[str] = []
    for filename in RESERVED_ORIGIN_FILES:
        for candidate in (root / filename, root / "docs" / filename):
            if candidate.exists() or candidate.is_symlink():
                found.append(candidate.relative_to(root).as_posix())
    return sorted(found)


def find_missing_or_empty_assets(root: Path, rel_paths: tuple[str, ...]) -> list[str]:
    """Return repo-relative paths for assets that are missing or zero-byte."""
    problems: list[str] = []
    for rel in rel_paths:
        path = root / rel
        if not path.is_file() or path.stat().st_size == 0:
            problems.append(rel)
    return sorted(problems)


def find_forbidden_legacy_phrases(text: str) -> list[str]:
    """Return any forbidden legacy Python migration or retired-feature phrases found."""
    lower = text.lower()
    return [phrase for phrase in FORBIDDEN_LEGACY_PHRASES if phrase in lower]


def _resolve_site_source(docs_dir: Path, url_path: str) -> Path | None:
    clean = url_path.strip("/")
    if not clean:
        return docs_dir / "index.md"
    direct = docs_dir / clean
    if direct.is_file():
        return direct
    for candidate in (docs_dir / f"{clean}.md", direct / "index.md"):
        if candidate.is_file():
            return candidate
    return None


def check_markdown_list_blank_lines(text: str) -> list[int]:
    """Return 1-based line numbers where a list starts without a preceding blank line."""
    violations: list[int] = []
    in_fence = False
    fence_marker = ""
    in_list = False
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence_match:
            marker = fence_match.group(1)[0]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
                fence_marker = ""
            continue
        if in_fence:
            continue
        if stripped == "":
            in_list = False
            continue
        if LIST_ITEM_RE.match(line):
            if not in_list and idx > 0:
                prev = lines[idx - 1]
                prev_stripped = prev.strip()
                if not (
                    prev_stripped == ""
                    or prev_stripped.startswith("#")
                    or prev_stripped.startswith(">")
                    or prev_stripped.startswith("<")
                ):
                    violations.append(idx + 1)
            in_list = True
            continue
        if in_list and (line.startswith("  ") or line.startswith("\t")):
            continue
        in_list = False
    return violations


class DocsSiteTests(unittest.TestCase):
    def test_mkdocs_config_and_requirements_contract(self) -> None:
        mkdocs_text = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        self.assertIn("site_url: https://anvilstate.com/", mkdocs_text)
        self.assertIn("repo_url: https://github.com/fakoli/anvil-state-rs", mkdocs_text)
        self.assertIn("anchors: warn", mkdocs_text)
        self.assertNotIn("pypi.org", mkdocs_text)
        self.assertNotIn("fakoli/anvil\n", mkdocs_text)

        req_lines = [
            line.strip()
            for line in (DOCS_DIR / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertEqual(
            req_lines,
            ["mkdocs>=1.6,<2", "mkdocs-material>=9.5,<10"],
            "docs/requirements.txt must pin only mkdocs and mkdocs-material for offline builds",
        )

        for template_name in ("main.html", "home.html"):
            content = (REPO_ROOT / "overrides" / template_name).read_text(encoding="utf-8")
            for forbidden in ("pypi", "uv tool", "forge.webp"):
                self.assertNotIn(
                    forbidden,
                    content.lower(),
                    f"overrides/{template_name} must not carry Python-era metadata ({forbidden})",
                )

        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("docs_site_test.py", ci_yml, "ci.yml docs job must run docs_site_test.py")
        self.assertIn("docs_parity_test.py", ci_yml, "ci.yml docs job must run docs_parity_test.py")
        self.assertIn("blog_evidence_test.py", ci_yml, "ci.yml docs job must run blog_evidence_test.py")
        self.assertIn("mkdocs build --strict", ci_yml, "ci.yml docs job must run mkdocs build --strict")

    def test_mkdocs_build_strict_succeeds(self) -> None:
        cmd = _mkdocs_command()
        with tempfile.TemporaryDirectory() as tmpdir:
            site_dir = Path(tmpdir) / "site"
            result = subprocess.run(
                [*cmd, "build", "--strict", "--site-dir", str(site_dir)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                result.returncode,
                0,
                f"mkdocs build --strict failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}",
            )
            self.assertTrue((site_dir / "sitemap.xml").is_file())
            robots = (site_dir / "robots.txt").read_text(encoding="utf-8")
            self.assertIn("Sitemap: https://anvilstate.com/sitemap.xml", robots)
            home = (site_dir / "index.html").read_text(encoding="utf-8")
            self.assertIn('"@type": "WebSite"', home)
            for name in ("google-site-verification", "msvalidate.01"):
                self.assertIn(f'<meta name="{name}"', home)

    def test_no_symlinks_and_fixture_rejects_symlink(self) -> None:
        watched = ("mkdocs.yml", "docs", "overrides", "scripts")
        self.assertEqual(find_symlinks(REPO_ROOT, watched), [])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "docs").mkdir()
            target = tmp / "docs" / "real.md"
            target.write_text("# Real\n", encoding="utf-8")
            link = tmp / "docs" / "link.md"
            link.symlink_to(target)
            self.assertEqual(find_symlinks(tmp, ("docs",)), ["docs/link.md"])

    def test_no_reserved_origin_files_and_fixture_rejects_them(self) -> None:
        self.assertEqual(find_reserved_origin_files(REPO_ROOT), [])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "docs").mkdir()
            (tmp / "mkdocs.origin-build.yml").write_text("site_name: bad\n", encoding="utf-8")
            (tmp / "Dockerfile.website-mkdocs").write_text("FROM scratch\n", encoding="utf-8")
            self.assertEqual(
                find_reserved_origin_files(tmp),
                ["Dockerfile.website-mkdocs", "mkdocs.origin-build.yml"],
            )

    def test_broken_relative_link_fixture_fails_strict_build(self) -> None:
        cmd = _mkdocs_command()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "docs").mkdir()
            (tmp / "mkdocs.yml").write_text(
                "\n".join(
                    [
                        "site_name: Fixture",
                        "docs_dir: docs",
                        "validation:",
                        "  links:",
                        "    not_found: warn",
                        "    anchors: warn",
                        "    unrecognized_links: warn",
                        "nav:",
                        "  - Home: index.md",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (tmp / "docs" / "index.md").write_text(
                "# Fixture\n\nSee [missing page](does-not-exist.md).\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [*cmd, "build", "--strict", "--site-dir", str(tmp / "site")],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                result.returncode,
                0,
                "mkdocs build --strict must fail non-zero on a broken relative link",
            )

    def test_no_private_strings_in_site_sources(self) -> None:
        files_to_check: list[Path] = [
            REPO_ROOT / "mkdocs.yml",
            REPO_ROOT / "docs" / "requirements.txt",
            REPO_ROOT / "scripts" / "mkdocs_hooks.py",
            *sorted((REPO_ROOT / "overrides").rglob("*")),
            *sorted((DOCS_DIR / "stylesheets").rglob("*.css")),
            *sorted((DOCS_DIR / "javascripts").rglob("*.js")),
            *_published_markdown_files(REPO_ROOT),
        ]
        leaks: list[str] = []
        for path in files_to_check:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pattern in PRIVATE_STRING_PATTERNS:
                match = pattern.search(text)
                if match:
                    leaks.append(f"{path.relative_to(REPO_ROOT).as_posix()}: {match.group(0)!r}")
        self.assertEqual(leaks, [], f"Private or machine-specific strings found: {leaks}")

    def test_no_ascii_box_art_and_clean_list_spacing_in_published_docs(self) -> None:
        published = _published_markdown_files(REPO_ROOT)
        self.assertTrue(published, "Expected at least one published Markdown file in docs/")
        for page in published:
            rel = page.relative_to(REPO_ROOT).as_posix()
            text = page.read_text(encoding="utf-8")
            self.assertIsNone(
                ASCII_BOX_ART_RE.search(text),
                f"{rel} must not contain ASCII box-frame art",
            )
            list_issues = check_markdown_list_blank_lines(text)
            self.assertEqual(
                list_issues,
                [],
                f"{rel} has Markdown lists missing a preceding blank line at lines {list_issues}",
            )

        # Negative fixture: list immediately following prose without a blank line fails.
        self.assertEqual(check_markdown_list_blank_lines("Intro:\n- item 1\n- item 2\n"), [2])

    def test_markdown_figure_images_resolve_to_nonempty_assets(self) -> None:
        published = _published_markdown_files(REPO_ROOT)
        missing: list[str] = []
        figure_img_re = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")
        for page in published:
            text = page.read_text(encoding="utf-8")
            for target in figure_img_re.findall(text):
                if re.match(r"https?://", target):
                    continue
                resolved = (page.parent / target).resolve()
                if not resolved.is_file() or resolved.stat().st_size == 0:
                    missing.append(f"{page.relative_to(REPO_ROOT).as_posix()} -> {target}")
        self.assertEqual(missing, [], f"Broken or empty Markdown image references: {missing}")

    def test_typography_and_grid_css_contract(self) -> None:
        for css_name in ("anvil.css", "home.css"):
            css = (DOCS_DIR / "stylesheets" / css_name).read_text(encoding="utf-8")

            font_sizes = [float(m.group(1)) for m in re.finditer(r"font-size:\s*(\d+(?:\.\d+)?)px", css)]
            self.assertTrue(
                any(size >= 16.0 for size in font_sizes),
                f"{css_name} must declare body font-size >= 16px",
            )

            line_heights = [float(m.group(1)) for m in re.finditer(r"line-height:\s*(\d+(?:\.\d+)?)", css)]
            self.assertTrue(
                any(1.68 <= lh <= 1.72 for lh in line_heights),
                f"{css_name} must declare body line-height within 1.68-1.72",
            )

            self.assertIn("minmax(0, 1fr)", css, f"{css_name} must use minmax(0, 1fr) grid tracks")
            self.assertIn("min-width: 0", css, f"{css_name} must apply min-width: 0 grid guards")

            code_block_match = re.search(r"> code\s*\{([^}]+)\}", css, flags=re.S)
            self.assertIsNotNone(code_block_match, f"{css_name} must style inline `> code` pills")
            assert code_block_match is not None
            code_rules = code_block_match.group(1)
            self.assertIn("border:", code_rules, f"{css_name} inline code pills must have a border")
            self.assertIn("padding:", code_rules, f"{css_name} inline code pills must have padding")
            self.assertIn(
                "margin-inline:",
                code_rules,
                f"{css_name} inline code pills must have horizontal margins",
            )

    def test_mkdocs_hooks_search_ranking(self) -> None:
        hooks_path = REPO_ROOT / "scripts" / "mkdocs_hooks.py"
        spec = importlib.util.spec_from_file_location("anvil_mkdocs_hooks", hooks_path)
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        self.assertGreater(module.search_metadata("getting-started.md")["boost"], 1)
        self.assertGreater(module.search_metadata("guides/claiming.md")["boost"], 1)
        self.assertGreater(module.search_metadata("faq.md")["boost"], 1)
        self.assertLess(module.search_metadata("concepts/why-rust.md")["boost"], 1)
        self.assertLess(module.search_metadata("blog/rewriting-anvil-in-rust.md")["boost"], 1)
        self.assertEqual(module.search_metadata("reference/cli.md"), {})

        explicit_page = SimpleNamespace(
            file=SimpleNamespace(src_uri="concepts/why-rust.md"),
            meta={"search": {"boost": 1.5}},
        )
        self.assertEqual(
            module.on_page_markdown("body", page=explicit_page, config=None, files=None),
            "body",
        )
        self.assertEqual(explicit_page.meta["search"], {"boost": 1.5})

        plain_page = SimpleNamespace(
            file=SimpleNamespace(src_uri="getting-started.md"),
            meta={},
        )
        module.on_page_markdown("body", page=plain_page, config=None, files=None)
        self.assertGreater(plain_page.meta["search"]["boost"], 1)

        sample = "See [delivery terms](architecture.md#delivery-terms) and [guide](architecture.md)."
        rewritten = module.rewrite_excluded_architecture_links(sample, architecture_published=False)
        self.assertIn(
            "https://github.com/fakoli/anvil-state-rs/blob/main/docs/architecture.md#delivery-terms",
            rewritten,
        )
        self.assertIn(
            "https://github.com/fakoli/anvil-state-rs/blob/main/docs/architecture.md)",
            rewritten,
        )
        self.assertEqual(
            module.rewrite_excluded_architecture_links(sample, architecture_published=True),
            sample,
        )

    def test_expected_visual_assets_exist_and_negative_fixture_rejects_empty(self) -> None:
        self.assertEqual(find_missing_or_empty_assets(REPO_ROOT, EXPECTED_IMAGE_ASSETS), [])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "docs" / "img").mkdir(parents=True)
            (tmp / "docs" / "img" / "logo.svg").write_bytes(b"")
            self.assertEqual(
                find_missing_or_empty_assets(
                    tmp,
                    ("docs/img/logo.svg", "docs/img/hero-rust.webp"),
                ),
                ["docs/img/hero-rust.webp", "docs/img/logo.svg"],
            )

    def test_recorded_demo_session_schema_and_hygiene(self) -> None:
        recorder = REPO_ROOT / "scripts" / "record-site-demo.sh"
        self.assertTrue(recorder.is_file(), "scripts/record-site-demo.sh must exist")
        self.assertTrue(os.access(recorder, os.X_OK), "scripts/record-site-demo.sh must be executable")

        session_path = DOCS_DIR / "demo" / "session.json"
        self.assertTrue(session_path.is_file(), "docs/demo/session.json must exist")
        raw_session = session_path.read_text(encoding="utf-8")
        for pattern in PRIVATE_STRING_PATTERNS:
            self.assertIsNone(
                pattern.search(raw_session),
                f"docs/demo/session.json leaked private string: {pattern.pattern}",
            )
        steps = json.loads(raw_session)
        self.assertIsInstance(steps, list)
        self.assertGreaterEqual(len(steps), 5)

        required_keys = {"act", "label", "comment", "cmd", "exit", "output"}
        for idx, step in enumerate(steps):
            self.assertTrue(
                required_keys <= set(step.keys()),
                f"step[{idx}] missing required keys: {required_keys - set(step.keys())}",
            )
            self.assertIsInstance(step["exit"], int)
            self.assertTrue(
                step["cmd"].startswith("anvil-rs "),
                f"step[{idx}] command must use anvil-rs: {step['cmd']!r}",
            )
            self.assertNotIn("\x1b[", step["output"], f"step[{idx}] leaked ANSI escape codes")

        refused = [s for s in steps if s["exit"] != 0]
        self.assertTrue(refused, "recorded session must demonstrate a fail-closed refusal (exit != 0)")
        self.assertTrue(
            any("replay equivalence verified" in s["output"] for s in steps),
            "recorded session must verify replay equivalence via anvil-rs doctor",
        )

    def test_landing_page_links_and_installation_contract(self) -> None:
        landing = (DOCS_DIR / "index.md").read_text(encoding="utf-8")
        refs = set(re.findall(r'\s(?:href|src|data-src|data-fallback-href)="([^"]+)"', landing))
        relative = {r for r in refs if not re.match(r"(?:https?:|mailto:|#)", r)}
        self.assertTrue(relative, "docs/index.md must link to local docs pages and assets")
        missing = sorted(
            r for r in relative if _resolve_site_source(DOCS_DIR, r.split("#")[0]) is None
        )
        self.assertEqual(missing, [], f"docs/index.md references missing local targets: {missing}")

        ids = set(re.findall(r'\sid="([^"]+)"', landing))
        anchors = set(re.findall(r'\shref="#([^"]+)"', landing))
        self.assertTrue(anchors <= ids, f"docs/index.md has dangling anchors: {sorted(anchors - ids)}")

        install_doc = (DOCS_DIR / "installation.md").read_text(encoding="utf-8")
        for required in (
            "anvil-state-rs",
            "anvil-rs",
            "SHA256SUMS.txt",
            "codex",
            "claude-code",
            "pi",
            "antigravity",
            "--rollback",
            '=== "macOS"',
            '=== "Linux"',
            '=== "Windows (PowerShell)"',
            "install.sh",
            "install.ps1",
            "scripts/install_smoke.py",
        ):
            self.assertIn(required, install_doc, f"docs/installation.md missing required token {required!r}")

    def test_container_guides_use_local_build_and_omit_ghcr(self) -> None:
        for guide in (REPO_ROOT / "README.md", DOCS_DIR / "installation.md", DOCS_DIR / "container-deployment.md"):
            with self.subTest(guide=guide):
                text = guide.read_text(encoding="utf-8")
                self.assertIn("docker build -t anvil-rs:local .", text)
                self.assertIn("docker run --rm --read-only --network none anvil-rs:local --version", text)
                self.assertNotIn("ghcr.io", text)
                self.assertNotIn("docker pull", text)
        deployment = (DOCS_DIR / "container-deployment.md").read_text(encoding="utf-8")
        self.assertIn("docker compose -f deploy/compose.yml up -d --pull never", deployment)

    def test_homepage_and_installation_expose_all_three_os_installers(self) -> None:
        index_md = (DOCS_DIR / "index.md").read_text(encoding="utf-8")
        for token in (
            'data-install-tab="macos"',
            'data-install-tab="linux"',
            'data-install-tab="windows"',
            "install.sh",
            "install.ps1",
        ):
            self.assertIn(token, index_md, f"docs/index.md missing 3-OS installer token {token!r}")

        cmd = _mkdocs_command()
        with tempfile.TemporaryDirectory() as tmpdir:
            site_dir = Path(tmpdir) / "site"
            result = subprocess.run(
                [*cmd, "build", "--strict", "--site-dir", str(site_dir)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            home_html = (site_dir / "index.html").read_text(encoding="utf-8")
            for token in ("macOS", "Linux", "Windows", "install.sh", "install.ps1"):
                self.assertIn(token, home_html, f"built index.html missing {token!r}")

            install_html = (site_dir / "installation" / "index.html").read_text(encoding="utf-8")
            for token in ("macOS", "Linux", "Windows (PowerShell)", "install.sh", "install.ps1", "install_smoke.py"):
                self.assertIn(token, install_html, f"built installation/index.html missing {token!r}")

    def test_no_legacy_python_migration_or_retired_features_in_published_docs_and_html(self) -> None:
        # Negative fixture: injected legacy install/migration phrase must be caught.
        self.assertEqual(
            find_forbidden_legacy_phrases("Install via uv tool install anvil-state or execution bundle"),
            ["uv tool install anvil-state", "execution bundle"],
        )

        for page in _published_markdown_files(REPO_ROOT):
            hits = find_forbidden_legacy_phrases(page.read_text(encoding="utf-8"))
            self.assertEqual(
                hits,
                [],
                f"{page.relative_to(REPO_ROOT).as_posix()} contains forbidden legacy phrases: {hits}",
            )

        cmd = _mkdocs_command()
        with tempfile.TemporaryDirectory() as tmpdir:
            site_dir = Path(tmpdir) / "site"
            result = subprocess.run(
                [*cmd, "build", "--strict", "--site-dir", str(site_dir)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            patterns = _excluded_patterns((REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
            arch_excluded = _is_excluded("architecture.md", patterns)
            for html_file in sorted(site_dir.rglob("*.html")):
                html_text = html_file.read_text(encoding="utf-8")
                hits = find_forbidden_legacy_phrases(html_text)
                self.assertEqual(
                    hits,
                    [],
                    f"built HTML {html_file.relative_to(site_dir).as_posix()} contains forbidden legacy phrases: {hits}",
                )
                if arch_excluded:
                    self.assertNotRegex(
                        html_text,
                        r'href="(?:\.\./)*architecture(?:\.md|/)?(?:#[^"]*)?"',
                        f"built HTML {html_file.relative_to(site_dir).as_posix()} links to excluded architecture page",
                    )


if __name__ == "__main__":
    unittest.main()
