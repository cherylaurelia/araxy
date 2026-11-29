"""Failing tests for defects a final review found in the fixes for the findings in the other test files.

Each test is one defect. It collects every failing case and asserts once.
"""
from __future__ import annotations

from typing import Any

from test_findings_graph import EXPLOIT, GraphSwarm, pt, scripted, units_of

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


def test_R2_defence_that_says_a_protection_is_missing_is_dropped_and_one_that_negates_the_attack_survives() -> None:
    """README step 3: "nothing checks this" cannot be filed as an objection; a reason that says the protection is present can."""
    files = {"app.py": 'import os\n\n\ndef handler(request):\n    n = int(request.args["n"])\n    return os.system("run %d" % n)\n'}
    says_missing = [
        "There is no server-side validation of the file name.",
        "There is no input length check before the copy.",
        "The handler does not perform any validation of the id.",
        "The template does not escape the comment body.",
        "The value is not HTML-escaped before it is written to the page.",
        "The path is not being properly sanitized.",
        "The code lacks any form of input validation.",
    ]
    says_present = [
        "The value is converted to an int on line 5, so no string escaping is needed and no shell text can get in.",
        "Only the three allow-listed values reach the call, so no attacker string is ever accepted by the check.",
        "The path is resolved and checked against the base folder, so it cannot escape and there is no way around the check.",
    ]

    def facts(user: str) -> dict[str, Any]:
        return {"functions": [{"name": "handler", "params": ["request"], "flows": [{
            "from": pt(files, "app.py", "external", "the n query parameter", 'n = int(request.args["n"])'),
            "to": pt(files, "app.py", "sink", "os.system", 'return os.system("run %d" % n)')}]}]}

    def ruling(user: str) -> dict[str, Any]:
        if "(the defence found no objection)" in user:
            return EXPLOIT
        return {**EXPLOIT, "rulings": [{"n": 1, "effect": "blocks_attack", "why": "The line really protects the call."}],
                "verdict": "protected"}

    def reported(reason: str) -> bool:
        def defender(user: str) -> dict[str, Any]:
            return {"objections": [{"hop": 1, "line": 5, "quote": 'n = int(request.args["n"])', "kind": "validation", "reason": reason}]}

        return bool(GraphSwarm(scripted(facts, defender, ruling), files=files).scan(units_of(files)).result.findings)

    wrongly_kept = [reason for reason in says_missing if not reported(reason)]
    wrongly_dropped = [reason for reason in says_present if reported(reason)]
    assert (wrongly_kept, wrongly_dropped) == ([], [])
