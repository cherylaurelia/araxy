"""Failing tests for defects a final review found in the fixes for the findings in the other test files.

Each test is one defect. It collects every failing case and asserts once.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest
from test_findings_graph import EXPLOIT, GraphSwarm, at, pt, scripted, units_of
from test_findings_pr import _repo, _Reviewers, _review

from araxy.llm import ScriptedModel
from araxy.review import ReviewSwarm
from araxy.symbols import SymbolIndex
from araxy.types import SourceFile, Unit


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


def test_R3_a_classmethod_called_through_its_class_skips_cls_and_an_explicit_self_is_passed() -> None:
    """graph.py _receiver_offset: a call 'leaves the callee's leading `self` or `cls` parameter to the receiver'; `Service.run(svc, x)` passes it."""
    classmethod_files = {"app.py": (
        'import os\n\n\nclass Service:\n    @classmethod\n    def create(cls, cmd):\n        os.system("run " + cmd)\n\n\n'
        'def handler(request):\n    name = request.args["name"]\n    Service.create(name)\n')}
    explicit_self_files = {"app.py": (
        'import os\n\n\nclass Service:\n    def run(self, a, b):\n        os.system("run " + a)\n\n\n'
        'def handler(request, svc):\n    name = request.args["name"]\n    Service.run(svc, name, "x")\n')}

    def linked(files: dict[str, str], callee: str, params: list[str], param: str, def_line: str, call_line: str, arg: int) -> bool:
        def facts(user: str) -> dict[str, Any]:
            return {"functions": [
                {"name": callee, "params": params, "flows": [{
                    "from": pt(files, "app.py", "param", param, def_line),
                    "to": pt(files, "app.py", "sink", "os.system", 'os.system("run " + ' + param + ")")}]},
                {"name": "handler", "params": ["request"], "flows": [{
                    "from": pt(files, "app.py", "external", "the name query parameter", 'request.args["name"]'),
                    "to": pt(files, "app.py", "call", callee, call_line, arg)}]}]}

        out = GraphSwarm(scripted(facts), files=files).scan(units_of(files))
        return [(f.line, f.flow_line) for f in out.result.findings] == [
            (at(files, "app.py", "os.system"), at(files, "app.py", 'request.args["name"]'))]

    not_linked = [label for label, ok in {
        "classmethod through its class": linked(classmethod_files, "Service.create", ["cls", "cmd"], "cmd", "def create(cls, cmd):", "Service.create(name)", 0),
        "explicit self": linked(explicit_self_files, "Service.run", ["self", "a", "b"], "a", "def run(self, a, b):", 'Service.run(svc, name, "x")', 1),
    }.items() if not ok]
    assert not_linked == []


def test_R4_strong_finding_is_introduced_only_by_a_change_in_what_the_checker_saw_and_relied_on(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """review.py _window: the --strong checker sees a window around the line and the changed lines outside it; the PR gate counts a finding only when 'the change touched the flaw'."""
    filler = "".join(f"def f{i}(a):\n    v = a + {i}\n    return v\n\n\n" for i in range(60))

    def introduced(name: str, before: str, after: str, flagged: str) -> bool:
        line = next(n for n, text in enumerate(after.split("\n"), 1) if text.strip() == flagged)
        reviewers = _Reviewers(
            spots=[{"line": line, "kind": "logic", "claim": "the value may be wrong", "reason": "see the line"}],
            check=lambda user: {
                "evidence": [{"line": line, "quote": flagged}], "reasoning": "it breaks", "status": "confirmed", "confidence": 0.9,
                "title": "defect", "comment": "this line is wrong", "severity": "high", "fix": "fix it"},
        )
        report = _review(_repo(tmp_path / name, {"m.py": before}, {"m.py": after}), reviewers, capsys, "--strong")
        (finding,) = report["findings"]
        return finding["introduced_by_change"]

    old_bug = "import os\n\n\n" + filler + "def first(items):\n    return items[0]\n"
    unrelated_change = old_bug.replace("v = a + 1\n", "v = a + 2\n", 1)
    guard = "def load(raw):\n    if raw is None:\n        raise ValueError(raw)\n    return raw\n\n\n"
    use = "def use(raw):\n    return load(raw).strip()\n"
    unguarded = guard.replace("    if raw is None:\n        raise ValueError(raw)\n", "")
    got = {
        "an old bug far from an unrelated change": introduced("old", old_bug, unrelated_change, "return items[0]"),
        "a guard deleted far from the line that needed it": introduced("guard", guard + filler + use, unguarded + filler + use, "return load(raw).strip()"),
    }
    assert got == {"an old bug far from an unrelated change": False, "a guard deleted far from the line that needed it": True}


def test_R5_a_big_rewrite_hands_each_unit_its_deleted_lines_in_time_that_does_not_grow_with_units_squared() -> None:
    """review.py _removed_for: 'The lines the change deleted in or just before `unit`, and those in a gap no unit covers'."""
    count, size, gap = 600, 8, 4
    stride = size + gap
    units = [Unit(file="big.py", language="python", start_line=1 + k * stride, end_line=k * stride + size,
                  text="x\n" * (size - 1) + "x", name=f"f{k}") for k in range(count)]
    deleted = [(n, f"old_{n}") for n in range(1, count * stride + 1) if n % 6]
    assert len(deleted) == 6000
    shown: dict[str, set[int]] = {}

    def reply(system: str, user: str) -> str:
        unit_lines = re.search(r'<code file="big.py" lines="(\d+-\d+)"', user)
        assert unit_lines is not None
        shown[unit_lines.group(1)] = {int(n) for n in re.findall(r"before line (\d+): old_", user)}
        return json.dumps({"defects": [], "needs": []})

    swarm = ReviewSwarm(ScriptedModel(reply), files={"big.py": "x\n" * (count * stride)}, added={"big.py": [(1, count * stride)]},
                        removed={"big.py": deleted})
    started = time.perf_counter()
    swarm.scan(units)
    seconds = time.perf_counter() - started

    expected: dict[str, set[int]] = {u.id.split(":")[1]: set() for u in units}
    for n, _ in deleted:
        k, r = divmod(n - 1, stride)
        for owner in ([k] if r <= size else [k, k + 1]):
            if owner < count:
                expected[units[owner].id.split(":")[1]].add(n)
    assert shown == expected
    assert seconds < 1, f"{seconds:.1f}s to hand 6000 deleted lines to 600 units"
