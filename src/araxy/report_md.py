"""The human-readable report: a Markdown document a developer can act on.

Everything a finding carries was written by a model or read from a scanned repo, so all of it is
treated as hostile: it is flattened so it cannot start new blocks, escaped so it cannot become
HTML, links, images or table cells, and code blocks get a fence longer than any run inside them.
"""
from __future__ import annotations

import math
import re
import unicodedata
from typing import Any

from .types import SEVERITIES, Evidence, Finding, ScanResult

_TITLE_CELL_MAX = 120
# Characters escaped with a backslash in running text (outside code spans).
_SPECIAL = frozenset("\\*_[]<>|#~&")
# Characters escaped in table cells and metadata, where no code spans are allowed.
_CELL_SPECIAL = _SPECIAL | {"`"}
_LEADING_MARK = re.compile(r"^[-+=]")
_LEADING_ORDERED = re.compile(r"^(\d+)([.)])")
_BACKTICK_RUN = re.compile(r"`+")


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
    Zero findings must read as "No vulnerabilities found" and still show scan details, unless
    the scan had errors or ran out of budget: then it says the scan did not finish.
    Model-written text is untrusted: escape pipes in table cells, and make sure text containing
    backticks or fences cannot break out of a code block (pick a longer fence). No HTML.
    """
    blocks: list[str] = [f"# {_label(title) or 'Araxy security review'}"]
    if target:
        blocks.append(f"**Target:** {_label(target)}")
    findings = result.findings
    blocks.append(_summary_line(findings, bool(result.errors or result.budget_exhausted)))
    if findings:
        blocks.append(_table(findings))
        pr_mode = any(f.introduced_by_change is not None for f in findings)
        for finding in findings:
            blocks.extend(_finding_section(finding, pr_mode))
    blocks.extend(_scan_details(result))
    return "\n\n".join(blocks) + "\n"


def _summary_line(findings: list[Finding], incomplete: bool = False) -> str:
    """'N findings: x critical, y high.' plus the PR-mode count, or the all-clear (unless the scan was incomplete)."""
    if not findings:
        if incomplete:
            return "The scan did not finish, so this is not an all-clear: no vulnerabilities were confirmed in the code it reviewed."
        return "No vulnerabilities found."
    counts: dict[str, int] = {}
    for f in findings:
        counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
    order = [s for s in SEVERITIES if s in counts] + sorted(s for s in counts if s not in SEVERITIES)
    parts = ", ".join(f"{counts[s]} {_plain(s)}" for s in order)
    noun = "finding" if len(findings) == 1 else "findings"
    line = f"{len(findings)} {noun}: {parts}."
    if any(f.introduced_by_change is not None for f in findings):
        introduced = sum(1 for f in findings if f.introduced_by_change is True)
        verb = "was" if introduced == 1 else "were"
        line += f" {introduced} {verb} introduced by this change."
    return line


def _table(findings: list[Finding]) -> str:
    """The one-row-per-finding summary table."""
    rows = ["| ID | Severity | Title | Location | Confidence |", "| --- | --- | --- | --- | --- |"]
    for f in findings:
        cells = (
            _plain(f.id),
            _plain(str(f.severity)),
            _plain(_truncate(_flatten(f.title), _TITLE_CELL_MAX)),
            _plain(f"{f.file}:{f.line}"),
            _percent(f.confidence),
        )
        rows.append("| " + " | ".join(cells) + " |")
    return "\n".join(rows)


def _finding_section(f: Finding, pr_mode: bool) -> list[str]:
    """The blocks describing one finding."""
    location = f"{f.file}:{f.line}"
    if isinstance(f.end_line, int) and isinstance(f.line, int) and f.end_line > f.line:
        location += f"-{f.end_line}"
    meta = [
        f"**Severity:** {_plain(str(f.severity))}",
        f"**Kind:** {_plain(f.category)}" if getattr(f, "category", "") else f"**CWE:** {_plain(f.cwe) or 'unclassified'}",
        f"**Confidence:** {_percent(f.confidence)}",
        f"**Location:** {_plain(location)}",
    ]
    if pr_mode:
        introduced = "unknown" if f.introduced_by_change is None else "yes" if f.introduced_by_change else "no"
        meta.append(f"**Introduced by this change:** {introduced}")
    blocks = [f"## {_plain(f.id)}: {_plain(f.title)}", " · ".join(meta)]
    blocks += ["**What is wrong**", _prose(f.description)]
    blocks += ["**Impact**", _prose(f.impact)]
    blocks += ["**How it is triggered**", _prose(f.reproduction)]
    blocks += ["**Evidence**", *_evidence(f.evidence)]
    if f.trace:
        blocks += ["**Trace**", "\n".join(f"{n}. {_inline(step)}" for n, step in enumerate(f.trace, 1))]
    blocks += ["**Fix**", _prose(f.fix)]
    return blocks


def _evidence(evidence: list[Evidence]) -> list[str]:
    """One file label and fenced `line| code` block per file, files in first-seen order."""
    if not evidence:
        return ["No evidence quoted."]
    by_file: dict[str, list[Evidence]] = {}
    for ev in evidence:
        by_file.setdefault(ev.file, []).append(ev)
    blocks: list[str] = []
    for path, items in by_file.items():
        items = sorted(items, key=lambda e: e.line if isinstance(e.line, int) else 0)
        width = max(len(str(e.line)) for e in items)
        body = "\n".join(f"{str(e.line):>{width}}| {_one_line(e.quote)}" for e in items)
        blocks.append(_block_start(_plain(path)) or "(unknown file)")
        blocks.append(_fence(body))
    return blocks


def _scan_details(result: ScanResult) -> list[str]:
    """The closing section: stats, errors and the budget note."""
    stats = result.stats
    lines: list[str] = []
    for key, label in (("units", "Units reviewed"), ("llm_calls", "Model calls")):
        if key in stats:
            lines.append(f"- {label}: {_number(stats[key])}")
    if stats.get("review_dropped_by_limit"):
        lines.append(f"- Confirmed defects left out by --max-comments: {_number(stats['review_dropped_by_limit'])}")
    tokens = [
        f"{_number(stats[key])} {name}"
        for key, name in (("prompt_tokens", "prompt"), ("completion_tokens", "completion"))
        if key in stats
    ]
    if tokens:
        lines.append(f"- Tokens: {', '.join(tokens)}")
    if "seconds" in stats:
        lines.append(f"- Seconds: {_number(stats['seconds'])}")
    blocks = ["## Scan details", "\n".join(lines) if lines else "No statistics recorded."]
    if result.errors:
        blocks += ["**Errors**", "\n".join(f"- {_inline(e)}" for e in result.errors)]
    if result.budget_exhausted:
        blocks.append(
            "The scan stopped early because its budget ran out, so some code was not reviewed."
        )
    return blocks


def _fence(body: str) -> str:
    """A fenced code block whose backtick fence is longer than any backtick run in the body."""
    longest = max((len(m) for m in _BACKTICK_RUN.findall(body)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{body}\n{fence}"


def _visible(text: str) -> str:
    """The text with control and format characters (escape sequences, bidi overrides, zero-width
    characters) shown as U+FFFD, so a report printed to a terminal cannot move the cursor, retitle
    the window or hide a finding. Tabs are kept."""
    return "".join(
        "\ufffd" if ch != "\t" and unicodedata.category(ch) in ("Cc", "Cf", "Cs") else ch for ch in text
    )


def _flatten(text: Any) -> str:
    """The text on one line: every kind of line break becomes a space, outer whitespace dropped."""
    return _visible(" ".join(part.strip() for part in str(text).splitlines() if part.strip()))


def _one_line(text: Any) -> str:
    """Code on one line with its indentation kept: line breaks become spaces."""
    return _visible(" ".join(str(text).splitlines()).rstrip())


_ZERO_WIDTH = "\u200b"
# No \b: GFM autolinks "www." after "_" too, and "_" is a word character to re.
_WWW = re.compile(r"(?i)www\.")


def _defuse(text: str) -> str:
    """Stop renderers from turning bare URLs into links and "@name" into a notification.

    Autolinking and mentions work on plain text, where escaping does not reach, so a zero-width
    space is put inside the pattern instead. The text reads the same.
    """
    text = text.replace("://", ":" + _ZERO_WIDTH + "//").replace("@", "@" + _ZERO_WIDTH)
    return _WWW.sub(lambda m: m.group(0)[:-1] + _ZERO_WIDTH + ".", text)


def _truncate(text: str, limit: int) -> str:
    """Text cut to at most `limit` characters, with an ellipsis when cut."""
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _plain(text: Any) -> str:
    """Untrusted text as one line of literal Markdown: every significant character escaped."""
    return "".join("\\" + ch if ch in _CELL_SPECIAL else ch for ch in _defuse(_flatten(text)))


def _label(text: Any) -> str:
    """The operator's own title or target, escaped like `_plain` but otherwise left as typed."""
    return "".join("\\" + ch if ch in _CELL_SPECIAL else ch for ch in _flatten(text))


def _prose(text: Any) -> str:
    """Untrusted multi-paragraph text; each paragraph is flattened to one escaped line."""
    paragraphs: list[list[str]] = [[]]
    for line in str(text).splitlines():
        if line.strip():
            paragraphs[-1].append(line)
        elif paragraphs[-1]:
            paragraphs.append([])
    rendered = [_inline("\n".join(p)) for p in paragraphs if p]
    return "\n\n".join(rendered) if rendered else "Not stated."


def _inline(text: Any) -> str:
    """Untrusted text as one line that keeps code spans but cannot start a block or emit HTML."""
    return _block_start(_escape_spans(_defuse(_flatten(text))))


def _block_start(line: str) -> str:
    """The line with a leading list marker or setext underline escaped, so it cannot open a block."""
    line = _LEADING_MARK.sub(lambda m: "\\" + m.group(0), line)
    return _LEADING_ORDERED.sub(lambda m: f"{m.group(1)}\\{m.group(2)}", line)


def _escape_spans(text: str) -> str:
    """Escape text outside code spans; matched backtick runs (CommonMark rules) pass verbatim.

    A run of three or more backticks at the very start is always escaped, since a line that
    opens with one looks like a code fence to some renderers.
    """
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "`":
            end = i
            while end < len(text) and text[end] == "`":
                end += 1
            size = end - i
            closer = re.compile(rf"(?<!`)`{{{size}}}(?!`)").search(text, end)
            if closer is None or (i == 0 and size >= 3):
                out.append("\\`" * size)
                i = end
            else:
                out.append(text[i : closer.end()])
                i = closer.end()
        else:
            out.append("\\" + ch if ch in _SPECIAL else ch)
            i += 1
    return "".join(out)


def _percent(value: Any) -> str:
    """A 0..1 confidence as a whole percentage, clamped; 'n/a' when it is not a number."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "n/a"
    if math.isnan(number):
        return "n/a"
    return f"{round(min(max(number, 0.0), 1.0) * 100)}%"


def _number(value: Any) -> str:
    """A stats value for display: ints with separators, floats to one decimal, else escaped text."""
    if isinstance(value, bool):
        return _plain(value)
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:,.1f}" if math.isfinite(value) else _plain(value)
    return _plain(value)
