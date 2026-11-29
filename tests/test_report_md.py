"""Tests for the Markdown report, including hostile model-written text."""
from __future__ import annotations

import re

import pytest

from araxy.report_md import render_markdown
from araxy.types import Evidence, Finding, ScanResult

FENCE_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def make_finding(**overrides: object) -> Finding:
    data: dict[str, object] = dict(
        id="AX-1",
        title="Command injection in export",
        cwe="CWE-78",
        severity="high",
        confidence=0.87,
        file="src/app/export.py",
        line=42,
        end_line=44,
        description="The `name` parameter reaches a shell.",
        impact="Remote command execution as the web user.",
        reproduction="Send a name containing shell metacharacters.",
        fix="Pass an argument list to `subprocess.run` without `shell=True`.",
        evidence=[Evidence("src/app/export.py", 44, 'subprocess.run(f"zip {name}", shell=True)')],
        trace=["`name` read from the query string", "passed to `build_cmd`"],
    )
    data.update(overrides)
    return Finding(**data)  # type: ignore[arg-type]


def stats() -> dict[str, object]:
    return {
        "units": 12,
        "llm_calls": 1234,
        "prompt_tokens": 98765,
        "completion_tokens": 4321,
        "seconds": 12.345,
    }


def fenced_regions(md: str) -> tuple[list[str], list[list[str]]]:
    """Split a report CommonMark-style into lines outside fences and the bodies of fences."""
    outside: list[str] = []
    blocks: list[list[str]] = []
    fence: str | None = None
    for line in md.split("\n"):
        if fence is None:
            m = FENCE_OPEN.match(line)
            if m:
                fence = m.group(1)
                blocks.append([])
            else:
                outside.append(line)
        else:
            stripped = line.strip()
            if stripped and set(stripped) == {fence[0]} and len(stripped) >= len(fence):
                fence = None
            else:
                blocks[-1].append(line)
    assert fence is None, "a code fence was left open"
    return outside, blocks


def table_cells(row: str) -> list[str]:
    """Split a GFM table row the way GFM does: a backslash protects the next character."""
    cells: list[str] = []
    current = ""
    i = 0
    while i < len(row):
        ch = row[i]
        if ch == "\\" and i + 1 < len(row):
            current += row[i : i + 2]
            i += 2
            continue
        if ch == "|":
            cells.append(current)
            current = ""
        else:
            current += ch
        i += 1
    cells.append(current)
    return [c.strip() for c in cells[1:-1]]


def table_rows(md: str) -> list[str]:
    return [line for line in md.split("\n") if line.startswith("| ")]


def unescaped(text: str, char: str) -> list[int]:
    """Positions of `char` not protected by an odd run of backslashes."""
    hits = []
    for i, ch in enumerate(text):
        if ch != char:
            continue
        j, slashes = i - 1, 0
        while j >= 0 and text[j] == "\\":
            slashes += 1
            j -= 1
        if slashes % 2 == 0:
            hits.append(i)
    return hits


def strip_code_spans(line: str) -> str:
    return re.sub(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", "", line)


# --- zero findings ------------------------------------------------------------------------------


def test_zero_findings_reads_as_clean_and_shows_details() -> None:
    md = render_markdown(ScanResult(stats=stats()))
    assert md.startswith("# Araxy security review\n")
    assert "No vulnerabilities found." in md
    assert "| ID |" not in md
    assert "## Scan details" in md
    assert "- Units reviewed: 12" in md
    assert "- Model calls: 1,234" in md
    assert "- Tokens: 98,765 prompt, 4,321 completion" in md
    assert "- Seconds: 12.3" in md
    assert md.endswith("\n") and not md.endswith("\n\n")


def test_zero_findings_without_stats() -> None:
    md = render_markdown(ScanResult())
    assert "No vulnerabilities found." in md
    assert "No statistics recorded." in md
    assert "stopped early" not in md
    assert "**Errors**" not in md


def test_custom_title_and_target() -> None:
    md = render_markdown(ScanResult(), title="Review of PR #7", target="acme/shop@abc123")
    assert md.startswith("# Review of PR \\#7\n")
    assert "**Target:** acme/shop@abc123" in md


def test_partial_stats_only_show_what_is_known() -> None:
    md = render_markdown(ScanResult(stats={"completion_tokens": 10, "seconds": 3}))
    assert "- Tokens: 10 completion" in md
    assert "- Seconds: 3" in md
    assert "Units reviewed" not in md
    assert "Model calls" not in md


def test_errors_and_budget_note() -> None:
    result = ScanResult(errors=["chunker failed on `a.py`", "timeout <b>x</b>"], budget_exhausted=True)
    md = render_markdown(result)
    assert "**Errors**" in md
    assert "- chunker failed on `a.py`" in md
    assert "- timeout \\<b\\>x\\</b\\>" in md
    assert "The scan stopped early" in md


# --- several findings ---------------------------------------------------------------------------


def several() -> list[Finding]:
    return [
        make_finding(id="AX-1", severity="high"),
        make_finding(id="AX-2", severity="critical", title="SQL injection", cwe="CWE-89", line=7, end_line=7),
        make_finding(id="AX-3", severity="high", title="Path traversal", cwe="CWE-22", trace=[]),
        make_finding(id="AX-4", severity="low", title="Weak hash", cwe="CWE-328", evidence=[]),
    ]


def test_summary_line_counts_by_severity_in_rank_order() -> None:
    md = render_markdown(ScanResult(findings=several()))
    assert "4 findings: 1 critical, 2 high, 1 low." in md
    assert "introduced by this change" not in md


def test_single_finding_uses_singular() -> None:
    md = render_markdown(ScanResult(findings=[make_finding()]))
    assert "1 finding: 1 high." in md


def test_table_has_one_row_per_finding_in_given_order() -> None:
    md = render_markdown(ScanResult(findings=several()))
    rows = table_rows(md)
    assert rows[0] == "| ID | Severity | Title | Location | Confidence |"
    assert rows[1] == "| --- | --- | --- | --- | --- |"
    body = [table_cells(r) for r in rows[2:]]
    assert [c[0] for c in body] == ["AX-1", "AX-2", "AX-3", "AX-4"]
    assert body[1] == ["AX-2", "critical", "SQL injection", "src/app/export.py:7", "87%"]
    assert all(len(c) == 5 for c in body)


def test_sections_follow_given_order_with_all_parts() -> None:
    md = render_markdown(ScanResult(findings=several(), stats=stats()))
    positions = [md.index(f"## AX-{n}: ") for n in (1, 2, 3, 4)]
    assert positions == sorted(positions)
    assert md.index("## AX-4: ") < md.index("## Scan details")
    first = md[positions[0] : positions[1]]
    for label in ("**What is wrong**", "**Impact**", "**How it is triggered**", "**Evidence**", "**Trace**", "**Fix**"):
        assert label in first
    order = [first.index(x) for x in ("What is wrong", "Impact", "How it is triggered", "Evidence", "Trace", "Fix")]
    assert order == sorted(order)
    assert "**Severity:** high · **CWE:** CWE-78 · **Confidence:** 87% · **Location:** src/app/export.py:42-44" in first
    assert "The `name` parameter reaches a shell." in first
    assert "1. `name` read from the query string\n2. passed to `build_cmd`" in first


def test_trace_omitted_when_empty_and_missing_evidence_stated() -> None:
    md = render_markdown(ScanResult(findings=several()))
    third = md[md.index("## AX-3: ") : md.index("## AX-4: ")]
    assert "**Trace**" not in third
    fourth = md[md.index("## AX-4: ") : md.index("## Scan details")]
    assert "No evidence quoted." in fourth


def test_single_line_location_has_no_range() -> None:
    md = render_markdown(ScanResult(findings=several()))
    second = md[md.index("## AX-2: ") : md.index("## AX-3: ")]
    assert "**Location:** src/app/export.py:7 " not in second
    assert "**Location:** src/app/export.py:7" in second
    assert "src/app/export.py:7-" not in second


def test_evidence_grouped_by_file_sorted_and_aligned() -> None:
    evidence = [
        Evidence("b.py", 100, "run(cmd)"),
        Evidence("a.py", 9, "    x = request.args['q']"),
        Evidence("b.py", 8, "cmd = build(x)"),
    ]
    md = render_markdown(ScanResult(findings=[make_finding(evidence=evidence)]))
    _, blocks = fenced_regions(md)
    assert blocks[0] == ["  8| cmd = build(x)", "100| run(cmd)"]
    assert blocks[1] == ["9|     x = request.args['q']"]
    assert md.index("b.py\n\n```") < md.index("a.py\n\n```")


def test_empty_text_fields_read_as_not_stated() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="", impact="  \n ", fix="")]))
    assert md.count("Not stated.") == 3


def test_multi_paragraph_prose_keeps_paragraphs() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="First line\ncontinues.\n\n\nSecond.")]))
    assert "First line continues.\n\nSecond." in md


# --- PR mode ------------------------------------------------------------------------------------


def test_pr_mode_counts_introduced_findings() -> None:
    findings = [
        make_finding(id="AX-1", introduced_by_change=True),
        make_finding(id="AX-2", introduced_by_change=False),
        make_finding(id="AX-3", introduced_by_change=True),
    ]
    md = render_markdown(ScanResult(findings=findings))
    assert "3 findings: 3 high. 2 were introduced by this change." in md
    assert md.count("**Introduced by this change:** yes") == 2
    assert md.count("**Introduced by this change:** no") == 1


def test_pr_mode_singular_and_unknown() -> None:
    findings = [make_finding(id="AX-1", introduced_by_change=True), make_finding(id="AX-2")]
    md = render_markdown(ScanResult(findings=findings))
    assert "1 was introduced by this change." in md
    assert "**Introduced by this change:** unknown" in md


def test_pr_mode_none_introduced() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(introduced_by_change=False)]))
    assert "0 were introduced by this change." in md


def test_full_scan_has_no_pr_wording() -> None:
    md = render_markdown(ScanResult(findings=[make_finding()]))
    assert "Introduced by this change" not in md
    assert "introduced by this change" not in md


# --- confidence and odd values ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "shown"),
    [(0.0, "0%"), (1.0, "100%"), (0.555, "56%"), (1.7, "100%"), (-0.2, "0%"), (float("nan"), "n/a"), ("x", "n/a")],
)
def test_confidence_is_a_clamped_percentage(value: object, shown: str) -> None:
    md = render_markdown(ScanResult(findings=[make_finding(confidence=value)]))
    assert table_cells(table_rows(md)[2])[4] == shown


def test_unknown_severity_is_counted_and_escaped() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(severity="sev|ere"), make_finding(severity="high")]))
    assert "2 findings: 1 high, 1 sev\\|ere." in md
    assert len(table_cells(table_rows(md)[2])) == 5


def test_stats_values_that_are_not_numbers_are_escaped() -> None:
    md = render_markdown(ScanResult(stats={"units": "<b>9</b>", "seconds": float("inf"), "llm_calls": True}))
    assert "- Units reviewed: \\<b\\>9\\</b\\>" in md
    assert "- Seconds: inf" in md
    assert "- Model calls: True" in md


# --- hostile text -------------------------------------------------------------------------------


def test_pipes_in_cells_do_not_add_columns() -> None:
    hostile = make_finding(id="AX|1", title="a | b || c", file="x|y.py")
    md = render_markdown(ScanResult(findings=[hostile]))
    cells = table_cells(table_rows(md)[2])
    assert len(cells) == 5
    assert cells[0] == "AX\\|1"
    assert cells[2] == "a \\| b \\|\\| c"
    assert cells[3] == "x\\|y.py:42"


def test_backslash_before_pipe_cannot_unescape_it() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(title="a\\|b\\\\|c\\")]))
    row = table_rows(md)[2]
    assert len(table_cells(row)) == 5
    assert len(unescaped(row, "|")) == 6


def test_newlines_in_title_keep_the_row_on_one_line() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(title="one\ntwo\r\n| --- |\u2028three")]))
    rows = table_rows(md)
    assert len(rows) == 3
    assert table_cells(rows[2])[2] == "one two \\| --- \\| three"


def test_backticks_in_cells_are_literal_not_code() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(title="`a|b` and ``` fence")]))
    cells = table_cells(table_rows(md)[2])
    assert len(cells) == 5
    assert cells[2] == "\\`a\\|b\\` and \\`\\`\\` fence"


def test_very_long_title_is_truncated_in_table_but_not_heading() -> None:
    title = "A" * 5000
    md = render_markdown(ScanResult(findings=[make_finding(title=title)]))
    cell = table_cells(table_rows(md)[2])[2]
    assert len(cell) <= 120 and cell.endswith("…")
    assert f"## AX-1: {title}\n" in md


def test_very_long_evidence_line_stays_in_its_block() -> None:
    quote = "x = '" + "y" * 20000 + "' + `z`"
    md = render_markdown(ScanResult(findings=[make_finding(evidence=[Evidence("a.py", 3, quote)])]))
    _, blocks = fenced_regions(md)
    assert blocks == [[f"3| {quote}"]]


def test_fences_in_evidence_get_a_longer_fence() -> None:
    quotes = ["```", "````python", "~~~", "x = '`````'"]
    ev = [Evidence("a.py", n, q) for n, q in enumerate(quotes, 1)]
    md = render_markdown(ScanResult(findings=[make_finding(evidence=ev)], stats=stats()))
    outside, blocks = fenced_regions(md)
    assert blocks == [[f"{n}| {q}" for n, q in enumerate(quotes, 1)]]
    assert "``````" in md  # five backticks inside, so a fence of six
    assert "## Scan details" in outside


def test_newline_inside_evidence_quote_cannot_close_the_fence() -> None:
    ev = [Evidence("a.py", 1, "ok\n```\n## Injected heading\n```")]
    md = render_markdown(ScanResult(findings=[make_finding(evidence=ev)], stats=stats()))
    outside, blocks = fenced_regions(md)
    assert len(blocks) == 1 and len(blocks[0]) == 1
    assert "## Injected heading" not in outside
    assert "## Scan details" in outside


def test_fences_and_headings_in_prose_cannot_open_blocks() -> None:
    hostile = "```\n# Fake heading\n~~~\n    indented code\n> quote\n- item\n+ item\n1. item\n2) item\n===\n---\n|a|b|\n|-|-|"
    findings = [make_finding(description=hostile, impact=hostile, reproduction=hostile, fix=hostile, trace=[hostile])]
    md = render_markdown(ScanResult(findings=findings, stats=stats(), errors=[hostile]))
    outside, blocks = fenced_regions(md)
    assert len(blocks) == 1  # only the evidence block
    headings = [line for line in outside if line.startswith("#")]
    assert headings == ["# Araxy security review", "## AX-1: Command injection in export", "## Scan details"]
    block_start = re.compile(r"^ {0,3}(>|[-+=*_]|\d+[.)]|`{3}|~{3}| )")
    hostile_lines = [line for line in outside if "Fake heading" in line]
    assert len(hostile_lines) == 6  # four prose fields, one trace item, one error
    for line in hostile_lines:
        # The report's own list items ("- " errors, "1. " trace) are allowed; what follows is not.
        content = re.sub(r"^(- |1\. )", "", line)
        assert not block_start.match(content), line
        assert content.startswith("\\`\\`\\` \\# Fake heading"), line
    assert len(table_rows(md)) == 3


def test_prose_lines_cannot_start_list_or_rule_markers() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="- a\n\n1. b\n\n+ c\n\n=== d\n\n12) e")]))
    assert "\\- a\n\n1\\. b\n\n\\+ c\n\n\\=== d\n\n12\\) e" in md


def test_html_is_escaped_everywhere() -> None:
    tag = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    findings = [
        make_finding(
            id=tag, title=tag, cwe=tag, file=tag, description=tag, impact=tag, reproduction=tag, fix=tag, trace=[tag]
        )
    ]
    md = render_markdown(ScanResult(findings=findings, errors=[tag]), title=tag, target=tag)
    outside, _ = fenced_regions(md)
    for line in outside:
        assert unescaped(strip_code_spans(line), "<") == [], line
        assert unescaped(strip_code_spans(line), ">") == [], line


def test_html_inside_evidence_is_literal_code() -> None:
    ev = [Evidence("t.html", 5, "<script>alert(1)</script>")]
    md = render_markdown(ScanResult(findings=[make_finding(evidence=ev)]))
    _, blocks = fenced_regions(md)
    assert blocks == [["5| <script>alert(1)</script>"]]


def test_links_and_images_are_neutralised() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="![x](http://evil/p.png) [y](javascript:1)")]))
    assert "!\\[x\\](http:\u200b//evil/p.png) \\[y\\](javascript:1)" in md


def test_www_after_an_underscore_is_broken_too() -> None:
    # GFM autolinks "www." after "_", which is a word character, so \b alone missed it.
    md = render_markdown(ScanResult(findings=[make_finding(
        file="src/x_www.evil.example/login.py", title="see _WWW.evil.example/fix", description="a9www.b.c")]))
    assert "www." not in md.lower()
    assert "x\\_www\u200b.evil.example" in md


def test_code_spans_in_prose_are_kept_verbatim() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="Calls `os.system(a|b <c>)` and ``x`y``.")]))
    assert "Calls `os.system(a|b <c>)` and ``x`y``." in md


def test_unmatched_backticks_in_prose_are_escaped() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="a ``` b ` c")]))
    assert "a \\`\\`\\` b \\` c" in md
    outside, blocks = fenced_regions(md)
    assert len(blocks) == 1


def test_leading_fence_in_prose_is_not_a_fence() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(fix="```python\nimport os\n```")]))
    outside, blocks = fenced_regions(md)
    assert len(blocks) == 1
    assert "\\`\\`\\`python import os \\`\\`\\`" in md


def test_markdown_emphasis_and_entities_are_literal() -> None:
    md = render_markdown(ScanResult(findings=[make_finding(description="*a* _b_ ~~c~~ &lt; #d")]))
    assert "\\*a\\* \\_b\\_ \\~\\~c\\~\\~ \\&lt; \\#d" in md


def test_hostile_path_in_evidence_label_is_escaped() -> None:
    ev = [Evidence("```\n# x <b>|", 1, "code")]
    md = render_markdown(ScanResult(findings=[make_finding(evidence=ev)]))
    outside, blocks = fenced_regions(md)
    assert blocks == [["1| code"]]
    assert "\\`\\`\\` \\# x \\<b\\>\\|" in outside


def test_output_is_deterministic() -> None:
    result = ScanResult(findings=several(), stats=stats(), errors=["e"], budget_exhausted=True)
    assert render_markdown(result) == render_markdown(result)
