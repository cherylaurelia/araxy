"""The human-readable report. STUB."""
from __future__ import annotations

from .types import ScanResult


def render_markdown(result: ScanResult, *, title: str = "Araxy security review", target: str = "") -> str:
    """A Markdown report a developer can act on, ending with a newline.

    Layout: title; one summary line (N findings: x critical, y high, ...) and, in PR mode (any
    finding has introduced_by_change not None), how many were introduced by the change; a
    summary table (id, severity, title, location as `file:line`, confidence as a percentage);
    then one section per finding in the given order with: what is wrong, impact, how it is
    triggered, the evidence as a fenced code block of `line| code` lines grouped by file, the
    trace as a numbered list when present, and the fix. Close with a short "Scan details"
    section from result.stats (units reviewed, model calls, tokens, seconds) plus any
    result.errors, and a plain note if result.budget_exhausted that the scan stopped early.
    Zero findings must read as "No vulnerabilities found" and still show scan details.
    Model-written text is untrusted: escape pipes in table cells, and make sure text containing
    backticks or fences cannot break out of a code block (pick a longer fence). No HTML.
    """
    raise NotImplementedError
