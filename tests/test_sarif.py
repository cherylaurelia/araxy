"""Tests for araxy.sarif: SARIF and JSON output."""
from __future__ import annotations

import json
from typing import Any

import pytest

from araxy import __version__
from araxy.sarif import to_json, to_sarif
from araxy.types import Evidence, Finding, ScanResult


def make(**overrides: Any) -> Finding:
    fields: dict[str, Any] = dict(
        id="ARX-001", title="Command injection", cwe="CWE-78", severity="critical", confidence=0.9,
        file="src/app.py", line=6, end_line=8, description="Input reaches a shell.", impact="RCE",
        reproduction="r", fix="Use an argument list.", evidence=[Evidence("src/app.py", 6, "run(cmd, shell=True)")],
        introduced_by_change=True,
    )
    fields.update(overrides)
    return Finding(**fields)


def only_run(log: dict[str, Any]) -> dict[str, Any]:
    (run,) = log["runs"]
    return run


def test_envelope_and_driver() -> None:
    log = to_sarif(ScanResult(), tool_version="9.9")
    assert log["version"] == "2.1.0" and log["$schema"].endswith("sarif-2.1.0.json")
    driver = only_run(log)["tool"]["driver"]
    assert driver["name"] == "Araxy" and driver["version"] == "9.9"
    assert driver["informationUri"] == "https://araxy.ai"
    assert driver["rules"] == [] and only_run(log)["results"] == []


def test_result_fields() -> None:
    run = only_run(to_sarif(ScanResult(findings=[make()])))
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["id"] == "CWE-78" and rule["helpUri"] == "https://cwe.mitre.org/data/definitions/78.html"
    (result,) = run["results"]
    assert result["ruleId"] == "CWE-78" and result["ruleIndex"] == 0
    assert result["level"] == "error"
    assert result["message"]["text"] == "Command injection: Input reaches a shell."
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": "src/app.py", "uriBaseId": "%SRCROOT%"}
    assert location["region"] == {"startLine": 6, "endLine": 8}
    assert result["relatedLocations"][0]["physicalLocation"]["region"]["startLine"] == 6
    props = result["properties"]
    assert props["confidence"] == 0.9 and props["severity"] == "critical"
    assert props["security-severity"] == "9.5"
    assert props["fix"] == "Use an argument list." and props["impact"] == "RCE"
    assert props["introducedByChange"] is True


@pytest.mark.parametrize(
    ("severity", "level", "score"),
    [("critical", "error", "9.5"), ("high", "error", "8.0"), ("medium", "warning", "5.5"), ("low", "note", "3.0"),
     ("info", "note", "1.0"), ("bogus", "note", "1.0")],
)
def test_levels_and_scores(severity: str, level: str, score: str) -> None:
    (result,) = only_run(to_sarif(ScanResult(findings=[make(severity=severity)])))["results"]
    assert result["level"] == level and result["properties"]["security-severity"] == score


def test_rules_are_distinct_and_unclassified_has_no_help() -> None:
    findings = [make(), make(line=40, end_line=40), make(cwe=""), make(cwe="CWE-89")]
    run = only_run(to_sarif(ScanResult(findings=findings)))
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["CWE-78", "araxy/unclassified", "CWE-89"]
    assert "helpUri" not in rules[1]
    assert [r["ruleIndex"] for r in run["results"]] == [0, 0, 1, 2]


def test_fingerprint_ignores_line_but_not_title() -> None:
    def fp(f: Finding) -> str:
        return only_run(to_sarif(ScanResult(findings=[f])))["results"][0]["partialFingerprints"]["araxy/v1"]

    assert fp(make()) == fp(make(line=60, end_line=61))
    assert fp(make()) != fp(make(title="Other"))
    assert fp(make()) != fp(make(file="b.py"))
    assert fp(make()) != fp(make(cwe="CWE-77"))


def test_bad_lines_and_paths_are_repaired() -> None:
    f = make(line=0, end_line=-5, file=".\\win\\path.py", evidence=[Evidence("x.py", 0, "q")])
    (result,) = only_run(to_sarif(ScanResult(findings=[f])))["results"]
    location = result["locations"][0]["physicalLocation"]
    assert location["region"] == {"startLine": 1, "endLine": 1}
    assert location["artifactLocation"]["uri"] == "win/path.py"
    assert result["relatedLocations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_hostile_text_stays_serialisable() -> None:
    f = make(title='"}]\x00<script>', description="\u202e override", fix="\n" * 3)
    text = json.dumps(to_sarif(ScanResult(findings=[f], errors=["unit: boom"], budget_exhausted=True)))
    log = json.loads(text)
    assert only_run(log)["invocations"][0]["executionSuccessful"] is False
    assert only_run(log)["results"][0]["message"]["text"].startswith('"}]\x00<script>')


def test_to_json() -> None:
    result = ScanResult(findings=[make()], stats={"units": 1}, errors=["e"], budget_exhausted=True)
    text = to_json(result)
    assert text.endswith("\n") and not text.endswith("\n\n")
    data = json.loads(text)
    assert data["araxy_version"] == __version__
    assert data["findings"][0]["evidence"][0]["quote"] == "run(cmd, shell=True)"
    assert {k: v for k, v in data.items() if k != "araxy_version"} == result.to_dict()
    assert Finding.from_dict(data["findings"][0]) == make()
    assert "\n    " in to_json(result, indent=4)
