"""Merging findings that describe the same flaw, and ordering what is left."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from .types import SEVERITIES, Evidence, Finding


def _severity_rank(finding: Finding) -> int:
    """0 for critical ... 4 for info; anything unknown ranks with info."""
    return SEVERITIES.index(finding.severity) if finding.severity in SEVERITIES else len(SEVERITIES) - 1


def _confidence(finding: Finding) -> float:
    value = finding.confidence
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return 0.0
    return float(value)


def _span(f: Finding) -> tuple[int, int]:
    return min(f.line, f.end_line), max(f.line, f.end_line)


def same_flaw(a: Finding, b: Finding, *, line_slack: int = 0) -> bool:
    """True when two findings are the same bug reported twice.

    Same file, and either (same CWE and line ranges within `line_slack` of each other; by
    default they must actually overlap) or (they share an evidence line and their CWEs are equal
    or one of them is empty). Overlapping chunks make this common, so it matters. The default
    slack is 0 because nearness is not sameness: the same kind of bug in five short functions
    in a row is five bugs.
    """
    if a.file != b.file:
        return False
    if a.category and b.category:  # both from the bug review: one comment per line
        return a.line == b.line
    if a.category or b.category:  # the same defect seen by both lines of specialists
        bug, flaw = (a, b) if a.category else (b, a)
        lo, hi = _span(flaw)
        return lo <= bug.line <= hi
    if a.cwe and a.cwe == b.cwe:
        a_lo, a_hi = _span(a)
        b_lo, b_hi = _span(b)
        if a_lo - line_slack <= b_hi and b_lo - line_slack <= a_hi:
            return True
    if a.cwe == b.cwe or not a.cwe or not b.cwe:
        a_lines = {(e.file, e.line) for e in a.evidence}
        return any((e.file, e.line) in a_lines for e in b.evidence)
    return False


def _better(a: Finding, b: Finding) -> bool:
    """Whether `a` should be kept over `b` when they are merged."""
    key_a = (-_severity_rank(a), _confidence(a), len(a.description))
    key_b = (-_severity_rank(b), _confidence(b), len(b.description))
    return key_a >= key_b


def _merge(a: Finding, b: Finding) -> Finding:
    keep, other = (a, b) if _better(a, b) else (b, a)
    evidence: dict[tuple[str, int], Evidence] = {}
    for e in [*keep.evidence, *other.evidence]:
        evidence.setdefault((e.file, e.line), e)
    trace = list(keep.trace)
    trace.extend(step for step in other.trace if step not in trace)
    hop_spans = list(keep.hop_spans)
    hop_spans.extend(span for span in other.hop_spans if span not in hop_spans)
    if keep.introduced_by_change is True or other.introduced_by_change is True:
        introduced: bool | None = True
    elif keep.introduced_by_change is False or other.introduced_by_change is False:
        introduced = False
    else:
        introduced = None
    lo = min(_span(keep)[0], _span(other)[0])
    hi = max(_span(keep)[1], _span(other)[1])
    flow_file = keep.flow_file or other.flow_file
    flows = [f for f in (keep, other) if f.flow_file == flow_file and f.flow_line > 0]
    return replace(
        keep,
        cwe=keep.cwe or other.cwe,
        line=lo,
        end_line=hi,
        flow_file=flow_file if flows else "",
        flow_line=min((f.flow_line for f in flows), default=0),
        flow_end_line=max((max(f.flow_line, f.flow_end_line) for f in flows), default=0),
        evidence=[evidence[k] for k in sorted(evidence)],
        trace=trace,
        hop_spans=hop_spans,
        introduced_by_change=introduced,
    )


def dedupe(findings: Sequence[Finding]) -> list[Finding]:
    """Merge duplicates and return the survivors ranked (see `rank`).

    When merging, keep the finding with the higher severity, then higher confidence, then the
    longer description; union the evidence (de-duplicated by file and line, sorted), the
    trace and the hop spans; widen line..end_line (and the flow span, when both are in the same
    file) to cover both; introduced_by_change is True if either is True,
    else False if either is False, else None. Merging is transitive. Inputs are not mutated.
    Survivors get stable ids "ARX-001", "ARX-002", ... in ranked order. A merge widens a span and
    so can make it meet a finding it did not meet before: passes repeat until none merges, which
    makes dedupe(dedupe(x)) equal dedupe(x).
    """
    count = len(findings)
    merged = _merge_pass(findings)
    while len(merged) < count:
        count = len(merged)
        merged = _merge_pass(merged)
    return [replace(f, id=f"ARX-{n:03d}") for n, f in enumerate(merged, 1)]


def _merge_pass(findings: Sequence[Finding]) -> list[Finding]:
    """One round of merging every group of findings that `same_flaw` links, ranked."""
    # Union-find over the pairwise relation, so A~B and B~C merge all three.
    parent = list(range(len(findings)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(findings)):
        for j in range(i + 1, len(findings)):
            if same_flaw(findings[i], findings[j]):
                parent[root(j)] = root(i)
    groups: dict[int, list[Finding]] = {}
    for i, f in enumerate(findings):
        groups.setdefault(root(i), []).append(f)
    merged: list[Finding] = []
    for members in groups.values():
        # Merge in a fixed order so the result does not depend on input order.
        ordered = rank(members)
        current = replace(ordered[0], evidence=list(ordered[0].evidence), trace=list(ordered[0].trace))
        for other in ordered[1:]:
            current = _merge(current, other)
        merged.append(current)
    return rank(merged)


def rank(findings: Sequence[Finding]) -> list[Finding]:
    """Order by severity (critical first), then confidence (high first), then file, then line."""
    return sorted(
        findings,
        key=lambda f: (_severity_rank(f), -_confidence(f), f.file, f.line, f.end_line, f.title, f.cwe, f.description),
    )
