"""Checking that the lines an agent quotes really exist. STUB.

Small models invent code. A finding survives only if its evidence can be found, verbatim, in
the file it names. This is plain string work, with no model in the loop.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from .types import Evidence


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
    raise NotImplementedError


def verify_all(evidence: Iterable[Evidence], files: Mapping[str, str]) -> tuple[list[Evidence], list[Evidence]]:
    """(kept, dropped): kept are corrected and de-duplicated by (file, line), in first-seen order."""
    raise NotImplementedError
