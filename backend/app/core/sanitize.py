"""Input sanitization helpers for user-generated content (Phase 11 hardening)."""

from __future__ import annotations

import html
import re

_TAG_RE = re.compile(r"<[^>]*>")
_SCRIPT_RE = re.compile(r"<\s*(script|iframe|object|embed|style)[^>]*>.*?<\s*/\s*\1\s*>", re.IGNORECASE | re.DOTALL)


def sanitize_markdown(value: str) -> str:
    """Store markdown as plain text without raw HTML so the UI can render it safely.

    Markdown syntax (*, _, #, -, `, >, links) is preserved; HTML tags and script blocks are removed.
    """
    cleaned = _SCRIPT_RE.sub("", value or "")
    cleaned = _TAG_RE.sub("", cleaned)
    cleaned = html.unescape(cleaned)
    return cleaned.strip()


def escape_html(value: str) -> str:
    return html.escape(value, quote=True)
