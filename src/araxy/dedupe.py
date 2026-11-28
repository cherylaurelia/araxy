"""Merging findings that describe the same flaw, and ordering what is left. STUB."""
from __future__ import annotations

from collections.abc import Sequence

from .types import Finding


def same_flaw(a: Finding, b: Finding, *, line_slack: int = 6) -> bool:
    """True when two findings are the same bug reported twice.

    Same file, and either (same CWE and line ranges within `line_slack` of each other) or
    (they share an evidence line and their CWEs are equal or one of them is empty).
    Overlapping chunks make this common, so it matters.
    """
    raise NotImplementedError


def dedupe(findings: Sequence[Finding]) -> list[Finding]:
    """Merge duplicates and return the survivors ranked (see `rank`).

    When merging, keep the finding with the higher severity, then higher confidence, then the
    longer description; union the evidence (de-duplicated by file and line, sorted) and the
    trace; widen line..end_line to cover both; introduced_by_change is True if either is True,
    else False if either is False, else None. Merging is transitive. Inputs are not mutated.
    Survivors get stable ids "ARX-001", "ARX-002", ... in ranked order.
    """
    raise NotImplementedError


def rank(findings: Sequence[Finding]) -> list[Finding]:
    """Order by severity (critical first), then confidence (high first), then file, then line."""
    raise NotImplementedError
