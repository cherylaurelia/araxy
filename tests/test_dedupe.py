"""Tests for araxy.dedupe: merging duplicate findings and ranking."""
from __future__ import annotations

import copy
import itertools
from typing import Any

from araxy.dedupe import dedupe, rank, same_flaw
from araxy.types import Evidence, Finding


def make(**overrides: Any) -> Finding:
    fields: dict[str, Any] = dict(
        id="", title="SQL injection", cwe="CWE-89", severity="high", confidence=0.8, file="app.py",
        line=10, end_line=12, description="d", impact="i", reproduction="r", fix="f",
        evidence=[Evidence("app.py", 10, "q = x")], trace=["entry"],
    )
    fields.update(overrides)
    return Finding(**fields)


def test_same_flaw_by_cwe_and_nearby_lines() -> None:
    a = make()
    lo, hi = min(a.line, a.end_line), max(a.line, a.end_line)
    # by default the ranges must really overlap: nearness is not sameness
    assert same_flaw(a, make(line=hi, end_line=hi + 5, evidence=[]))
    assert not same_flaw(a, make(line=hi + 1, end_line=hi + 1, evidence=[]))
    assert not same_flaw(a, make(line=hi + 6, end_line=hi + 6, evidence=[]))
    assert same_flaw(a, make(line=hi + 6, end_line=hi + 6, evidence=[]), line_slack=6)
    assert not same_flaw(a, make(line=hi + 7, end_line=hi + 7, evidence=[]), line_slack=6)
    assert lo <= hi
    assert not same_flaw(a, make(file="other.py", evidence=[]))
    assert not same_flaw(a, make(cwe="CWE-78", evidence=[]))


def test_same_flaw_by_shared_evidence_line() -> None:
    a = make()
    far = make(line=200, end_line=200, cwe="", evidence=[Evidence("app.py", 10, "q = x")])
    assert same_flaw(a, far)
    assert same_flaw(far, a)
    assert not same_flaw(a, make(line=200, end_line=200, cwe="CWE-78", evidence=[Evidence("app.py", 10, "q")]))
    assert not same_flaw(make(cwe="", evidence=[]), make(cwe="", evidence=[]))


def test_merge_keeps_the_stronger_and_unions_the_rest() -> None:
    weak = make(severity="medium", confidence=0.99, line=12, end_line=20, description="longer description",
                evidence=[Evidence("app.py", 20, "b"), Evidence("app.py", 10, "dup")], trace=["entry", "hop"],
                introduced_by_change=False)
    strong = make(severity="critical", confidence=0.5, title="Strong", introduced_by_change=None)
    (merged,) = dedupe([weak, strong])
    assert merged.title == "Strong" and merged.severity == "critical"
    assert (merged.line, merged.end_line) == (10, 20)
    assert [(e.line, e.quote) for e in merged.evidence] == [(10, "q = x"), (20, "b")]
    assert merged.trace == ["entry", "hop"]
    assert merged.introduced_by_change is False
    assert merged.id == "ARX-001"


def test_tie_breaks_on_confidence_then_description() -> None:
    a = make(confidence=0.7, title="A")
    b = make(confidence=0.9, title="B")
    assert dedupe([a, b])[0].title == "B"
    c = make(description="short", title="C")
    d = make(description="much longer", title="D")
    assert dedupe([c, d])[0].title == "D"


def test_introduced_by_change_merging() -> None:
    for left, right, expected in [(True, False, True), (None, True, True), (None, False, False), (None, None, None)]:
        (merged,) = dedupe([make(introduced_by_change=left), make(introduced_by_change=right)])
        assert merged.introduced_by_change is expected


def test_merging_is_transitive_and_order_independent() -> None:
    chain = [make(line=10, end_line=16, evidence=[]), make(line=16, end_line=22, evidence=[]),
             make(line=22, end_line=24, evidence=[])]
    results = {tuple((f.line, f.end_line, f.title) for f in dedupe(list(p))) for p in itertools.permutations(chain)}
    assert results == {((10, 24, "SQL injection"),)}


def test_the_same_weakness_in_neighbouring_functions_stays_separate() -> None:
    # get_user, get_order, get_item, get_cart, get_pay: five short functions, five injections
    five = [make(line=n, end_line=n, title=f"SQL injection in f{n}", evidence=[Evidence("app.py", n, f"q{n}")])
            for n in (3, 8, 13, 18, 23)]
    assert [(f.line, f.end_line) for f in sorted(dedupe(five), key=lambda f: f.line)] == [
        (3, 3), (8, 8), (13, 13), (18, 18), (23, 23)]


def test_inputs_are_not_mutated() -> None:
    a = make(evidence=[Evidence("app.py", 11, "a")])
    b = make(evidence=[Evidence("app.py", 12, "b")], line=11)
    before = copy.deepcopy([a, b])
    dedupe([a, b])
    assert [a, b] == before


def test_ids_follow_rank() -> None:
    findings = [make(severity="low", file="b.py"), make(severity="critical", file="z.py"),
                make(severity="high", file="a.py", confidence=0.1), make(severity="high", file="a.py", cwe="CWE-1",
                                                                         line=90, end_line=90, confidence=0.9)]
    out = dedupe(findings)
    assert [(f.id, f.severity, f.confidence) for f in out] == [
        ("ARX-001", "critical", 0.8), ("ARX-002", "high", 0.9), ("ARX-003", "high", 0.1), ("ARX-004", "low", 0.8)]


def test_rank_orders_by_severity_confidence_file_line() -> None:
    fs = [make(severity="info", title="i"), make(severity="bogus", title="u"),  # type: ignore[arg-type]
          make(file="b.py", title="b"), make(file="a.py", line=5, title="a5"), make(file="a.py", line=1, title="a1"),
          make(confidence=0.99, file="z.py", title="z")]
    titles = [f.title for f in rank(fs)]
    assert titles[:4] == ["z", "a1", "a5", "b"]
    assert set(titles[4:]) == {"i", "u"}


def test_empty() -> None:
    assert dedupe([]) == [] and rank([]) == []
