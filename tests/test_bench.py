"""Tests for araxy.bench: loading, scoring and rendering the CVE review benchmark."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from araxy.bench import BenchResult, Case, CaseScore, Expected, load_cases, render_bench, run_bench, score_case
from araxy.types import Evidence, Finding


def finding(file: str = "src/a.c", line: int = 10, end_line: int | None = None, cwe: str = "CWE-787",
            evidence: list[Evidence] | None = None) -> Finding:
    return Finding(id="", title="t", cwe=cwe, severity="high", confidence=0.9, file=file, line=line,
                   end_line=line if end_line is None else end_line, description="", impact="", reproduction="",
                   fix="", evidence=evidence or [])


def case(*expected: Expected) -> Case:
    return Case(id="CVE-1", repo="/r", base="a", head="b", expected=expected or (Expected("src/a.c", 10, 12, "CWE-787"),))


def write(tmp_path: Path, payload: Any) -> Path:
    path = tmp_path / "cases.json"
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload))
    return path


GOOD = {"id": "CVE-2025-1", "repo": "checkouts/x", "base": "v1", "head": "v2", "severity": "high",
        "description": "overflow", "expected": [{"file": "./src\\a.c", "start_line": 3, "end_line": 4, "cwe": "CWE-787",
                                                  "note": "memcpy"}]}


def test_load_cases(tmp_path: Path) -> None:
    (loaded,) = load_cases(write(tmp_path, {"cases": [GOOD]}))
    assert loaded.id == "CVE-2025-1" and loaded.base == "v1" and loaded.head == "v2"
    assert loaded.repo == str(tmp_path / "checkouts" / "x")
    assert loaded.expected == (Expected("src/a.c", 3, 4, "CWE-787", "memcpy"),)
    assert loaded.severity == "high" and loaded.description == "overflow"


def test_absolute_repo_is_kept(tmp_path: Path) -> None:
    (loaded,) = load_cases(write(tmp_path, {"cases": [{**GOOD, "repo": "/abs/repo"}]}))
    assert loaded.repo == "/abs/repo"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"id": None}, "id"),
        ({"id": 7}, "id"),
        ({"repo": ""}, "repo"),
        ({"base": ["x"]}, "base"),
        ({"head": None}, "head"),
        ({"expected": []}, "expected"),
        ({"expected": "x"}, "expected"),
        ({"expected": [{"file": "a", "start_line": 5, "end_line": 4}]}, "start_line"),
        ({"expected": [{"file": "a", "start_line": True, "end_line": 4}]}, "start_line"),
        ({"expected": [{"file": "a", "start_line": 1}]}, "end_line"),
        ({"expected": [{"start_line": 1, "end_line": 1}]}, "file"),
        ({"expected": [{"file": "a", "start_line": 0, "end_line": 1}]}, "at least 1"),
        ({"expected": [{"file": "a", "start_line": 1, "end_line": 1, "cwe": 78}]}, "cwe"),
        ({"expected": ["x"]}, "expected[0]"),
        ({"severity": 3}, "severity"),
    ],
)
def test_load_cases_rejects_bad_fields(tmp_path: Path, change: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as caught:
        load_cases(write(tmp_path, {"cases": [{**GOOD, **change}]}))
    assert message in str(caught.value)


@pytest.mark.parametrize("payload", ["not json", "[]", {"cases": {}}, {"nope": []}, {"cases": ["x"]}, '{"cases": []}x'])
def test_load_cases_rejects_bad_files(tmp_path: Path, payload: Any) -> None:
    with pytest.raises(ValueError):
        load_cases(write(tmp_path, payload))


def test_duplicate_ids(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="duplicate"):
        load_cases(write(tmp_path, {"cases": [GOOD, GOOD]}))


def test_empty_case_list_is_allowed(tmp_path: Path) -> None:
    assert load_cases(write(tmp_path, {"cases": []})) == []


def test_score_found_located_and_false_positives() -> None:
    c = case(Expected("src/a.c", 10, 12, "CWE-787"), Expected("src/b.c", 50, 50))
    score = score_case(c, [finding(line=14), finding(line=11), finding(file="src/b.c", line=47, cwe="CWE-1"),
                           finding(file="src/c.c")])
    assert (score.expected, score.found, score.located, score.false_positives) == (2, 2, 0, 1)
    assert score.solved


def test_score_wrong_cwe_is_located_only() -> None:
    score = score_case(case(), [finding(cwe="CWE-89")])
    assert (score.found, score.located, score.false_positives) == (0, 1, 0)
    assert not score.solved
    assert score_case(case(), [finding(cwe="cwe-787")]).found == 1


def test_score_slack_and_evidence_lines() -> None:
    assert score_case(case(), [finding(line=16)]).found == 0
    assert score_case(case(), [finding(line=16)], line_slack=4).found == 1
    assert score_case(case(), [finding(line=90, evidence=[Evidence("src/a.c", 11, "x")])]).found == 1
    assert score_case(case(), [finding(line=90, evidence=[Evidence("src/other.c", 11, "x")])]).found == 0
    assert score_case(case(), [finding(file="./src\\a.c", line=1, end_line=30)]).found == 1


def test_run_bench_records_errors_and_totals() -> None:
    good, bad = case(), Case(id="broken", repo="/r", base="a", head="b", expected=(Expected("x", 1, 1),))

    def scan(c: Case) -> list[Finding]:
        if c.id == "broken":
            raise RuntimeError("git failed")
        return [finding(), finding(file="z.c")]

    result = run_bench([good, bad], scan)
    assert [s.case_id for s in result.scores] == ["CVE-1", "broken"]
    assert result.scores[1].error == "RuntimeError: git failed" and not result.scores[1].solved
    totals = result.totals()
    assert totals == {"cases": 2, "solved": 1, "expected": 2, "found": 1, "located": 0, "false_positives": 1,
                      "recall": 0.5, "precision": 0.5}


def test_totals_empty() -> None:
    assert BenchResult().totals()["recall"] == 0.0 and BenchResult().totals()["precision"] == 0.0


def test_render_bench() -> None:
    result = BenchResult([CaseScore("CVE-1", 1, 1, 0, 0), CaseScore("bad\x1b[31m\nid", 2, 0, 0, 0, error="boom\nx")])
    text = render_bench(result)
    assert text.endswith("\n")
    lines = text.splitlines()
    assert len(lines) == 4
    assert "solved" in lines[1] and "error: boom x" in lines[2]
    assert "\x1b" not in text
    assert lines[-1].startswith("total: 1/2 cases solved")
