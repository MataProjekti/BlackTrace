"""Version comparison with packaging.version and a tolerant fallback for non-PEP440 versions."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")


def _fallback_tokens(raw: str) -> list[tuple[int, int, str]]:
    tokens: list[tuple[int, int, str]] = []
    for match in _TOKEN_RE.findall(raw.lower()):
        if match.isdigit():
            tokens.append((0, int(match), ""))
        else:
            tokens.append((1, 0, match))
    return tokens


def _compare_token_lists(a: list[tuple[int, int, str]], b: list[tuple[int, int, str]]) -> int:
    length = max(len(a), len(b))
    for i in range(length):
        left = a[i] if i < len(a) else (0, 0, "")
        right = b[i] if i < len(b) else (0, 0, "")
        if left == right:
            continue
        # Compare numeric vs numeric, text vs text, and numeric before text (1.2 < 1.2a) for padding.
        if left[0] != right[0]:
            # At the same position a missing component (0) is smaller than a suffix letter.
            if left == (0, 0, "") and right[0] == 1:
                return -1
            if right == (0, 0, "") and left[0] == 1:
                return 1
            return -1 if left[0] < right[0] else 1
        return -1 if left < right else 1
    return 0


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1. Uses PEP 440 when possible, otherwise a tolerant token comparison."""
    left_clean = (left or "").strip().lower().lstrip("v")
    right_clean = (right or "").strip().lower().lstrip("v")
    try:
        lv, rv = Version(left_clean), Version(right_clean)
    except InvalidVersion:
        return _compare_token_lists(_fallback_tokens(left_clean), _fallback_tokens(right_clean))
    if lv < rv:
        return -1
    if lv > rv:
        return 1
    return 0


def version_in_range(
    version: str | None,
    *,
    exact: str | None = None,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    """Check whether `version` satisfies a CPE version range.

    Returns False when the version is unknown or the range has no usable bound;
    callers decide how to surface uncertain matches.
    """
    if not version or not str(version).strip():
        return False
    v = str(version).strip().lstrip("v")
    has_range = any([start_including, start_excluding, end_including, end_excluding])
    if not has_range:
        # CPE criteria version is only an exact-version match when no range bounds exist.
        if exact and exact not in {"*", "-"}:
            return compare_versions(v, exact) == 0
        return False
    if start_including and compare_versions(v, start_including) < 0:
        return False
    if start_excluding and compare_versions(v, start_excluding) <= 0:
        return False
    if end_including and compare_versions(v, end_including) > 0:
        return False
    if end_excluding and compare_versions(v, end_excluding) >= 0:
        return False
    return True
