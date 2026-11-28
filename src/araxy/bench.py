"""Scoring a scanner against known vulnerabilities: the CVE review benchmark. STUB.

A case is a real change that introduced a vulnerability later assigned a CVE. The scanner is
shown only the change, and scores if it flags the flaw. Cases live in a JSON file so the set
can be refreshed with recent CVEs, which keeps models from having memorised the answers.
This module holds no case data of its own.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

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
        raise NotImplementedError


def load_cases(path: str | Path) -> list[Case]:
    """Read a cases file: {"cases": [{id, repo, base, head, expected: [{file, start_line, end_line, cwe?, note?}], ...}]}.

    Validate strictly and raise ValueError naming the case and field on anything missing or of
    the wrong type, on duplicate ids, on start_line > end_line, or on an empty expected list.
    Resolve a relative `repo` against the cases file's directory.
    """
    raise NotImplementedError


def score_case(case: Case, findings: Sequence[Finding], *, line_slack: int = 3) -> CaseScore:
    """Match findings to expected flaws.

    A finding hits an expected flaw when the files are equal (compare normalised, forward
    slashes) and [finding.line, finding.end_line] or any evidence line overlaps
    [start_line - line_slack, end_line + line_slack]. Each expected flaw is counted once however
    many findings hit it; a finding that hits any expected flaw is not a false positive.
    """
    raise NotImplementedError


def run_bench(cases: Sequence[Case], scan: Callable[[Case], Sequence[Finding]]) -> BenchResult:
    """Run `scan` on every case and score it. An exception from `scan` becomes that case's `error`."""
    raise NotImplementedError


def render_bench(result: BenchResult) -> str:
    """A plain-text table, one row per case, and a totals line. Ends with a newline."""
    raise NotImplementedError
