"""Checking that the lines an agent quotes really exist.

Small models invent code. A finding survives only if its evidence can be found, verbatim, in
the file it names. This is plain string work, with no model in the loop.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from .types import Evidence, shown, split_lines

_MIN_CHARS = 4
_LINE_PREFIX = re.compile(r"^\s*\d+\s*\|")


def _collapse(text: str) -> str:
    """Strip the ends and collapse every run of whitespace to one space."""
    return " ".join(text.split())


def _normalise_quote(quote: str) -> str:
    """The first non-blank line of a quote, without a "NNN| " prefix, whitespace collapsed."""
    for raw in quote.splitlines():
        line = _collapse(_LINE_PREFIX.sub("", raw, count=1))
        if line:
            return line
    return ""


def _resolve_path(path: str, files: Mapping[str, str]) -> str | None:
    """The key in `files` that `path` names, tolerating "./" and backslashes; None if unknown."""
    if path in files:
        return path
    cleaned = path.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned if cleaned in files else None


def verify_evidence(ev: Evidence, files: Mapping[str, str], *, window: int = 8) -> Evidence | None:
    """Return the evidence with its line corrected, or None if the quote is not in the file.

    `files` maps repo-relative path -> full text. Compare after normalising: strip a leading
    "NNN| " line-number prefix from the quote, strip the ends, collapse runs of whitespace.
    The quote matches a line if the normalised quote is contained in the normalised line (or is
    equal to it); quotes shorter than 4 non-space characters never match. A quote spanning
    several lines matches if its first non-blank line matches (report that line).
    Search the cited line first, then outward within `window` lines, then the whole file
    (nearest match to the cited line wins). An unknown file returns None. The returned
    Evidence carries the true line number and the real source line, stripped, as its quote.
    """
    if not isinstance(ev.file, str) or not isinstance(ev.quote, str):
        return None
    path = _resolve_path(ev.file, files)
    if path is None or not isinstance(files[path], str):
        return None
    needle = _normalise_quote(ev.quote)
    if len(needle.replace(" ", "")) < _MIN_CHARS:
        return None
    lines = split_lines(files[path])
    cited = ev.line if isinstance(ev.line, int) and not isinstance(ev.line, bool) else 0

    def matches(n: int) -> bool:
        return 1 <= n <= len(lines) and (needle in _collapse(lines[n - 1]) or needle in _collapse(shown(lines[n - 1])))

    def found(n: int) -> Evidence:
        return Evidence(file=path, line=n, quote=lines[n - 1].strip())

    if matches(cited):
        return found(cited)
    for distance in range(1, max(window, 0) + 1):
        for n in (cited - distance, cited + distance):
            if matches(n):
                return found(n)
    hits = [n for n in range(1, len(lines) + 1) if matches(n)]
    if not hits:
        return None
    return found(min(hits, key=lambda n: (abs(n - cited), n)))


def verify_all(evidence: Iterable[Evidence], files: Mapping[str, str]) -> tuple[list[Evidence], list[Evidence]]:
    """(kept, dropped): kept are corrected and de-duplicated by (file, line), in first-seen order."""
    kept: list[Evidence] = []
    dropped: list[Evidence] = []
    seen: set[tuple[str, int]] = set()
    for ev in evidence:
        checked = verify_evidence(ev, files)
        if checked is None:
            dropped.append(ev)
            continue
        key = (checked.file, checked.line)
        if key not in seen:
            seen.add(key)
            kept.append(checked)
    return kept, dropped
