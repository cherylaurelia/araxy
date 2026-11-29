"""Failing tests for defects a final review found in the fixes for the findings in the other test files.

Each test is one defect. It collects every failing case and asserts once.
"""
from __future__ import annotations

from araxy.symbols import SymbolIndex
from araxy.types import SourceFile


def _span(language: str, text: str, name: str):
    found = SymbolIndex([SourceFile("f." + language, language, text)]).lookup(name, limit=1)
    return (found[0].start_line, found[0].end_line) if found else None


def test_R1_snippet_runs_to_the_body_end_when_a_paren_is_left_open_by_a_lifetime_or_a_callback():
    """symbols.py lookup: 'runs to the end of the definition (balanced braces, or the indented block for Python)'."""
    rust_next = (
        "impl<'a> Parser<'a> {\n"
        "    pub fn next(&mut self, input: &'a str) -> &'a str {\n"
        "        let x = input.trim();\n"
        "        if x.is_empty() {\n"
        "            return input;\n"
        "        }\n"
        "        x\n"
        "    }\n"
        "}\n"
    )
    rust_lib = (
        "fn from(cow: Cow<'_, str>) -> Box<str> {\n"
        "    match cow {\n"
        "        Cow::Borrowed(s) => Box::from(s),\n"
        "        Cow::Owned(s) => Box::from(s),\n"
        "    }\n"
        "}\n"
        "\n"
        "fn read_all(r: &mut Reader<'_>) -> io::Result<Vec<u8>> {\n"
        "    let mut out = Vec::new();\n"
        "    while let Some(b) = r.next()? {\n"
        "        out.push(b);\n"
        "    }\n"
        "    Ok(out)\n"
        "}\n"
    )
    handler = (
        "const handler = (req) => db.query(sql, (err, rows) => {\n"
        "  if (err) throw err\n"
        "  send(rows)\n"
        "  log(rows)\n"
        "  done()\n"
        "})\n"
    )
    js_arrows = (
        "const waitForDrain = () => new Promise((resolve, reject) => {\n"
        "  client.once('drain', resolve);\n"
        "  client.once('error', reject);\n"
        "  exec(userInput);\n"
        "});\n"
        "\n"
        "const poolId = (() => {\n"
        "  const raw = decode(input);\n"
        "  return run(raw);\n"
        "})();\n"
    )
    cases = [
        ("rust", "next", rust_next, (2, 8)),
        ("rust", "from", rust_lib, (1, 6)),
        ("rust", "read_all", rust_lib, (8, 14)),
        ("javascript", "handler", handler, (1, 6)),
        ("javascript", "waitForDrain", js_arrows, (1, 5)),
        ("javascript", "poolId", js_arrows, (7, 10)),
    ]
    failures = [(language, name, got, expected) for language, name, text, expected in cases
                if (got := _span(language, text, name)) != expected]
    assert not failures, f"snippet ended early: {failures}"
