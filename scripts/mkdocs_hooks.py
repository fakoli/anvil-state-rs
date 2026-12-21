"""MkDocs build hooks for the Anvil State docs site (registered in ``mkdocs.yml``)."""

from __future__ import annotations

from fnmatch import fnmatch
from typing import Any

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


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch(path, pattern) for pattern in patterns)


def search_metadata(path: str) -> dict[str, Any]:
    """Return the ``search`` metadata implied by a docs-relative page path."""
    if _matches(path, _DEMOTED):
        return {"boost": _DEMOTED_BOOST}
    if _matches(path, _PROMOTED):
        return {"boost": _PROMOTED_BOOST}
    return {}


def on_page_markdown(markdown: str, *, page: Any, **_: Any) -> str:
    """Apply path-based search metadata without overriding explicit front matter."""
    implied = search_metadata(page.file.src_uri)
    if implied:
        explicit = page.meta.get("search")
        merged = dict(implied)
        if isinstance(explicit, dict):
            merged.update(explicit)
        page.meta["search"] = merged
    return markdown
