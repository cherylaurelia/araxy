"""Scoring a scanner against known vulnerabilities: the CVE review benchmark.

A case is a real change that introduced a vulnerability later assigned a CVE. The scanner is
shown only the change, and scores if it flags the flaw. Cases live in a JSON file so the set
can be refreshed with recent CVEs, which keeps models from having memorised the answers.
This module holds no case data of its own.
"""
from __future__ import annotations

import json
import posixpath
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agents.hypothesis import normalise_cwe
from .types import Finding


@dataclass(frozen=True)
class Expected:
    """Where a known flaw lives. A finding hits it if it is in `file` and overlaps the lines."""

    file: str
    start_line: int
    end_line: int
    cwe: str = ""  # optional; when set, a hit with a different CWE counts as "located" only
    note: str = ""


@dataclass(frozen=True)
class Case:
    id: str  # e.g. "CVE-2025-12345" or any label
    repo: str  # path to a local checkout (relative paths are relative to the cases file)
    base: str  # git ref before the change
    head: str  # git ref of the change that introduced the flaw
    expected: tuple[Expected, ...]
    severity: str = ""
    description: str = ""


@dataclass
class CaseScore:
    case_id: str
    expected: int
    found: int  # expected flaws hit with a matching (or unspecified) CWE
    located: int  # expected flaws hit at the right place but with a different CWE
    false_positives: int  # findings that hit no expected flaw
    error: str = ""

    @property
    def solved(self) -> bool:
        """Every expected flaw was found."""
        return not self.error and self.expected > 0 and self.found == self.expected


@dataclass
class BenchResult:
    scores: list[CaseScore] = field(default_factory=list)

    def totals(self) -> dict[str, float]:
        """{"cases", "solved", "expected", "found", "located", "false_positives", "recall", "precision"}

        recall = found / expected; precision = found / (found + false_positives); 0.0 when the
        denominator is 0. Cases with an error count as unsolved and add their expected flaws.
        """
        expected = sum(s.expected for s in self.scores)
        found = sum(s.found for s in self.scores)
        located = sum(s.located for s in self.scores)
        false_positives = sum(s.false_positives for s in self.scores)
        return {
            "cases": float(len(self.scores)),
            "solved": float(sum(1 for s in self.scores if s.solved)),
            "expected": float(expected),
            "found": float(found),
            "located": float(located),
            "false_positives": float(false_positives),
            "recall": found / expected if expected else 0.0,
            "precision": found / (found + false_positives) if found + false_positives else 0.0,
        }


def load_cases(path: str | Path) -> list[Case]:
    """Read a cases file: {"cases": [{id, repo, base, head, expected: [{file, start_line, end_line, cwe?, note?}], ...}]}.

    Validate strictly and raise ValueError naming the case and field on anything missing or of
    the wrong type, on duplicate ids, on start_line > end_line, or on an empty expected list.
    Resolve a relative `repo` against the cases file's directory.
    """
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError('a cases file must be an object with a "cases" list')
    cases: list[Case] = []
    seen: set[str] = set()
    for index, raw in enumerate(data["cases"]):
        label = f"case #{index + 1}"
        if not isinstance(raw, dict):
            raise ValueError(f"{label}: must be an object")
        case_id = _field(raw, "id", str, label)
        label = f"case {case_id!r}"
        if case_id in seen:
            raise ValueError(f"{label}: duplicate id")
        seen.add(case_id)
        repo = _field(raw, "repo", str, label)
        base = _field(raw, "base", str, label)
        head = _field(raw, "head", str, label)
        severity = _field(raw, "severity", str, label, "")
        description = _field(raw, "description", str, label, "")
        expected_raw = raw.get("expected")
        if not isinstance(expected_raw, list) or not expected_raw:
            raise ValueError(f"{label}: field 'expected' must be a non-empty list")
        expected: list[Expected] = []
        for n, item in enumerate(expected_raw):
            where = f"{label}: expected[{n}]"
            if not isinstance(item, dict):
                raise ValueError(f"{where}: must be an object")
            start = _field(item, "start_line", int, where)
            end = _field(item, "end_line", int, where)
            if start < 1 or end < 1:
                raise ValueError(f"{where}: line numbers must be at least 1")
            if start > end:
                raise ValueError(f"{where}: start_line {start} is after end_line {end}")
            expected.append(
                Expected(
                    file=_normal_path(_field(item, "file", str, where)),
                    start_line=start,
                    end_line=end,
                    cwe=_field(item, "cwe", str, where, ""),
                    note=_field(item, "note", str, where, ""),
                )
            )
        repo_path = Path(repo)
        if not repo_path.is_absolute():
            repo_path = path.parent / repo_path
        cases.append(
            Case(
                id=case_id,
                repo=str(repo_path),
                base=base,
                head=head,
                expected=tuple(expected),
                severity=severity,
                description=description,
            )
        )
    return cases


_MISSING = object()


def _field(data: dict[str, Any], name: str, kind: type, label: str, default: Any = _MISSING) -> Any:
    """data[name], checked to be of `kind` (bool never counts as int; strings must be non-empty)."""
    if name not in data or data[name] is None:
        if default is _MISSING:
            raise ValueError(f"{label}: missing field {name!r}")
        return default
    value = data[name]
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ValueError(f"{label}: field {name!r} must be {kind.__name__}, got {type(value).__name__}")
    if kind is str and default is _MISSING and not value.strip():
        raise ValueError(f"{label}: field {name!r} must not be empty")
    return value


def _normal_path(path: str) -> str:
    """A repo-relative path with forward slashes and no leading "./"."""
    cleaned = posixpath.normpath(path.replace("\\", "/"))
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _cwe(value: object) -> str:
    """A weakness id in one form ("CWE-78" for "78", "cwe-078", "CWE-78: ..."); else the text upper-cased."""
    return normalise_cwe(value) or str(value).strip().upper()


def score_case(case: Case, findings: Sequence[Finding], *, line_slack: int = 3) -> CaseScore:
    """Match findings to expected flaws.

    A finding hits an expected flaw when the files are equal (compare normalised, forward
    slashes) and [finding.line, finding.end_line] or any evidence line overlaps
    [start_line - line_slack, end_line + line_slack]. Each expected flaw is counted once however
    many findings hit it; a finding that hits any expected flaw is not a false positive.
    """
    false_positives = 0
    status = [0] * len(case.expected)  # 0 missed, 1 located, 2 found
    for finding in findings:
        hit_any = False
        for i, exp in enumerate(case.expected):
            if not _hits(finding, exp, line_slack):
                continue
            hit_any = True
            cwe_ok = not exp.cwe.strip() or _cwe(exp.cwe) == _cwe(finding.cwe)
            status[i] = max(status[i], 2 if cwe_ok else 1)
        if not hit_any:
            false_positives += 1
    found = sum(1 for s in status if s == 2)
    located = sum(1 for s in status if s == 1)
    return CaseScore(
        case_id=case.id,
        expected=len(case.expected),
        found=found,
        located=located,
        false_positives=false_positives,
    )


def _hits(finding: Finding, exp: Expected, slack: int) -> bool:
    if _normal_path(str(finding.file)) != _normal_path(exp.file):
        return False
    lo, hi = exp.start_line - slack, exp.end_line + slack
    spans = [(min(finding.line, finding.end_line), max(finding.line, finding.end_line))]
    spans.extend((e.line, e.line) for e in finding.evidence if _normal_path(str(e.file)) == _normal_path(exp.file))
    return any(a <= hi and lo <= b for a, b in spans)


def run_bench(cases: Sequence[Case], scan: Callable[[Case], Sequence[Finding]]) -> BenchResult:
    """Run `scan` on every case and score it. An exception from `scan` becomes that case's `error`."""
    result = BenchResult()
    for case in cases:
        try:
            findings = list(scan(case))
        except Exception as exc:  # noqa: BLE001 - one broken case must not end the benchmark
            result.scores.append(
                CaseScore(
                    case_id=case.id,
                    expected=len(case.expected),
                    found=0,
                    located=0,
                    false_positives=0,
                    error=f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__,
                )
            )
            continue
        result.scores.append(score_case(case, findings))
    return result


def render_bench(result: BenchResult) -> str:
    """A plain-text table, one row per case, and a totals line. Ends with a newline."""
    header = ("case", "expected", "found", "located", "false+", "result")
    rows = [header]
    for s in result.scores:
        outcome = f"error: {_one_line(s.error)}" if s.error else ("solved" if s.solved else "missed")
        rows.append((_one_line(s.case_id), str(s.expected), str(s.found), str(s.located), str(s.false_positives), outcome))
    widths = [max(len(r[i]) for r in rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(r[:-1], widths)) + "  " + r[-1] for r in rows]
    t = result.totals()
    lines.append(
        f"total: {int(t['solved'])}/{int(t['cases'])} cases solved, "
        f"{int(t['found'])}/{int(t['expected'])} flaws found, {int(t['located'])} located, "
        f"{int(t['false_positives'])} false positives, "
        f"recall {t['recall']:.2f}, precision {t['precision']:.2f}"
    )
    return "\n".join(lines) + "\n"


def _one_line(text: str) -> str:
    """Printable, single-line text for the table."""
    return "".join(ch if ch.isprintable() else "?" for ch in " ".join(str(text).split()))[:200]
