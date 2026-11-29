"""Machine-readable output: SARIF for code-scanning tools, and plain JSON."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import quote

from . import __version__
from .types import Finding, ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_UNCLASSIFIED = "araxy/unclassified"
_CWE = re.compile(r"CWE-(\d+)\Z")
_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def _rule_id(finding: Finding) -> str:
    cwe = finding.cwe.strip() if isinstance(finding.cwe, str) else ""
    return cwe or _UNCLASSIFIED


def _rel(path: str) -> str:
    rel = str(path).replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return rel.lstrip("/")


def _uri(path: str) -> str:
    return quote(_rel(path), safe="/", errors="replace")


def _line(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 1 else 1


def _rule(rule_id: str) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": rule_id.replace("/", "-"),
        "shortDescription": {"text": rule_id if rule_id != _UNCLASSIFIED else "Unclassified weakness"},
    }
    match = _CWE.match(rule_id)
    if match:
        rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{match.group(1)}.html"
    return rule


def _fingerprint(finding: Finding, seen: dict[str, int]) -> str:
    """A stable identity for the finding that does not move when lines above it are edited.

    Weakness, file, title and the quoted code it rests on. Two findings that still agree on all
    of those (the same flaw twice in one file) are told apart by their order of appearance, so
    code scanning does not fold them into one alert.
    """
    quotes = sorted({" ".join(str(e.quote).split()) for e in finding.evidence})
    key = "\0".join((str(finding.cwe), _rel(finding.file), str(finding.title), *quotes))
    occurrence = seen.get(key, 0)
    seen[key] = occurrence + 1
    if occurrence:
        key = f"{key}\0{occurrence}"
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()


def _result(finding: Finding, rule_index: int, seen: dict[str, int]) -> dict[str, Any]:
    start = _line(finding.line)
    end = max(start, _line(finding.end_line))
    severity = finding.severity if finding.severity in _LEVELS else "info"
    message = str(finding.title).strip()
    if str(finding.description).strip():
        message = f"{message}: {str(finding.description).strip()}" if message else str(finding.description).strip()
    related = [
        {
            "id": n,
            "physicalLocation": {
                "artifactLocation": {"uri": _uri(e.file), "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": _line(e.line), "snippet": {"text": str(e.quote)}},
            },
            "message": {"text": str(e.quote)},
        }
        for n, e in enumerate(finding.evidence, 1)
    ]
    result: dict[str, Any] = {
        "ruleId": _rule_id(finding),
        "ruleIndex": rule_index,
        "level": _LEVELS[severity],
        "message": {"text": message or "Possible vulnerability"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(finding.file), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": start, "endLine": end},
                }
            }
        ],
        "partialFingerprints": {"araxy/v1": _fingerprint(finding, seen)},
        "properties": {
            "id": finding.id,
            "confidence": finding.confidence,
            "severity": severity,
            "security-severity": _SCORES[severity],
            "fix": finding.fix,
            "impact": finding.impact,
            "introducedByChange": finding.introduced_by_change,
        },
    }
    if related:
        result["relatedLocations"] = related
    return result


def to_sarif(result: ScanResult, *, tool_version: str = "0.1.0") -> dict[str, Any]:
    """A SARIF 2.1.0 log (`$schema` and `version` set) that GitHub code scanning accepts.

    One run, tool.driver.name "Araxy", informationUri "https://araxy.ai". One rule per distinct
    CWE (id = the CWE, e.g. "CWE-78"; findings without one use "araxy/unclassified"), with a
    helpUri to cwe.mitre.org for real CWEs. One result per finding: ruleId, message.text (title
    plus description), level (critical/high -> error, medium -> warning, low/info -> note),
    a physicalLocation with artifactLocation.uri (the repo-relative path, forward slashes,
    uriBaseId "%SRCROOT%") and region startLine/endLine (endLine >= startLine >= 1),
    relatedLocations for the evidence lines, partialFingerprints {"araxy/v1": stable hash of
    cwe + file + title, NOT the line number}, and properties: confidence, severity,
    "security-severity" (a string score: critical 9.5, high 8.0, medium 5.5, low 3.0, info 1.0),
    fix, impact, introducedByChange. Must be JSON-serialisable.
    """
    rule_ids: list[str] = []
    for finding in result.findings:
        rule_id = _rule_id(finding)
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
    seen: dict[str, int] = {}
    results = [_result(f, rule_ids.index(_rule_id(f)), seen) for f in result.findings]
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "Araxy",
                "version": tool_version,
                "informationUri": "https://araxy.ai",
                "rules": [_rule(r) for r in rule_ids],
            }
        },
        "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The root of the scanned repository."}}},
        "results": results,
        "invocations": [
            {
                "executionSuccessful": not result.errors and not result.budget_exhausted,
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": str(e)}} for e in result.errors
                ],
            }
        ],
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def to_json(result: ScanResult, *, indent: int = 2) -> str:
    """result.to_dict() as JSON text with a trailing newline, plus a top-level "araxy_version"."""
    data = {"araxy_version": __version__, **result.to_dict()}
    return json.dumps(data, indent=indent, default=str) + "\n"
