"""Machine-readable output: SARIF for code-scanning tools, and plain JSON. STUB."""
from __future__ import annotations

from typing import Any

from .types import ScanResult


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
    raise NotImplementedError


def to_json(result: ScanResult, *, indent: int = 2) -> str:
    """result.to_dict() as JSON text with a trailing newline, plus a top-level "araxy_version"."""
    raise NotImplementedError
