"""MkDocs build hooks for the Anvil State docs site (registered in ``mkdocs.yml``)."""

from __future__ import annotations

import re
from fnmatch import fnmatch
from textwrap import shorten
from typing import Any

from jinja2.filters import do_striptags
from markupsafe import escape

# Search ranking: user guides and onboarding outrank deep architecture notes
# and blog/design records. Maintainer working material is kept out of the build
# altogether by ``exclude_docs`` in ``mkdocs.yml``.
_DEMOTED = (
    "blog/*",
    "concepts/*",
    "decisions/*",
    "design/*",
)
_PROMOTED = (
    "getting-started.md",
    "guides/*",
    "how-to/*",
    "faq.md",
    "glossary.md",
)

_DEMOTED_BOOST = 0.2
_PROMOTED_BOOST = 2

_GITHUB_DOCS_BLOB_BASE = "https://github.com/fakoli/anvil-state-rs/blob/main/docs/"
_EXCLUDED_ARCH_LINK_RE = re.compile(r"\]\((architecture\.md(?:#[^)\s]+)?)\)")


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch(path, pattern) for pattern in patterns)


def search_metadata(path: str) -> dict[str, Any]:
    """Return the ``search`` metadata implied by a docs-relative page path."""
    if _matches(path, _DEMOTED):
        return {"boost": _DEMOTED_BOOST}
    if _matches(path, _PROMOTED):
        return {"boost": _PROMOTED_BOOST}
    return {}


def rewrite_excluded_architecture_links(markdown: str, *, architecture_published: bool) -> str:
    """Rewrite relative ``architecture.md`` links to GitHub blob URLs while excluded."""
    if architecture_published:
        return markdown
    return _EXCLUDED_ARCH_LINK_RE.sub(rf"]({_GITHUB_DOCS_BLOB_BASE}\1)", markdown)


def on_page_markdown(markdown: str, *, page: Any, files: Any = None, **_: Any) -> str:
    """Apply path-based search metadata and prevent 404s to excluded architecture.md."""
    implied = search_metadata(page.file.src_uri)
    if implied:
        explicit = page.meta.get("search")
        merged = dict(implied)
        if isinstance(explicit, dict):
            merged.update(explicit)
        page.meta["search"] = merged

    architecture_published = False
    if files is not None:
        doc_pages = getattr(files, "documentation_pages", None)
        if callable(doc_pages):
            architecture_published = any(
                getattr(f, "src_uri", None) == "architecture.md" for f in doc_pages()
            )
    return rewrite_excluded_architecture_links(
        markdown, architecture_published=architecture_published
    )


def on_page_content(html, *, page, **kwargs):
    """Use the introduction when the author hasn't supplied a search snippet."""
    if not page.meta.get("description"):
        for paragraph in re.findall(r"<p>(.*?)</p>", html, re.DOTALL):
            text = do_striptags(paragraph)
            if len(text) >= 50 and "<img" not in paragraph:
                # Material interpolates descriptions into an unescaped HTML attribute.
                page.meta["description"] = escape(shorten(text, width=165, placeholder="…"))
                break
    return html
