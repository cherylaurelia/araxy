"""Regression tests for what the first runs against a real (small, local) model exposed.

A 7B model, shown several look-alike functions in one unit, "refuted" every real flaw by quoting
the safe function next door; one runaway reply cost a whole file; and a retry at temperature 0
fell into the same loop as the first attempt.
"""
from __future__ import annotations

import json
from typing import Any

from araxy.agents.hypothesis import HypothesisAgent
from araxy.agents.reporter import ReporterAgent
from araxy.agents.skeptic import SkepticAgent
from araxy.agents.surface import SurfaceAgent
from araxy.agents.tracer import TracerAgent
from araxy.chunker import chunk_file, enclosing_definition
from araxy.cli import _build_parser as build_parser, _load_judge
from araxy.jsonio import ask_json
from araxy.llm import Completion, ScriptedModel
from araxy.swarm import Swarm
from araxy.types import EntryPoint, Flow, Hypothesis, SourceFile, Unit

APP = '''import subprocess

LIMIT = 10


def ping(request):
    host = request.args["host"]
    return subprocess.run("ping -c 1 " + host, shell=True)


def ping_list(request):
    host = request.args["host"]
    return subprocess.run(["ping", "-c", "1", "--", host])


class Reports:
    def render(self, request):
        name = request.args["name"]
        return open("/srv/reports/" + name).read()
'''
JS = '''const PARTNERS = ["https://pay.example.com"];

function leave(req, res) {
  const next = req.query.next;
  res.redirect(next);
}

function leaveListed(req, res) {
  const next = req.query.next;
  if (!PARTNERS.includes(next)) {
    return res.status(400).send("unknown");
  }
  res.redirect(next);
}
'''


def unit_of(text: str = APP, path: str = "app.py", language: str = "python") -> Unit:
    (unit,) = chunk_file(SourceFile(path, language, text))
    return unit


def line_of(needle: str, text: str = APP) -> int:
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


# ------------------------------------------------------------------ which function is a line in


def test_enclosing_definition_python() -> None:
    unit = unit_of()
    start = line_of("def ping(")
    assert enclosing_definition(unit, start + 1) == (start, start + 2, "ping")
    assert enclosing_definition(unit, line_of('["ping", "-c"'))[2] == "ping_list"
    assert enclosing_definition(unit, line_of("LIMIT = 10")) is None  # a global, in no definition
    assert enclosing_definition(unit, 0) is None and enclosing_definition(unit, 999) is None


def test_enclosing_definition_descends_into_a_class() -> None:
    unit = unit_of()
    start, end, name = enclosing_definition(unit, line_of("open("))
    assert name == "render" and start == line_of("def render") and end == line_of("open(")


def test_enclosing_definition_javascript_and_unknown_language() -> None:
    unit = unit_of(JS, "server.js", "javascript")
    assert enclosing_definition(unit, line_of("res.redirect(next);", JS))[2] == "leave"
    assert enclosing_definition(unit, line_of("PARTNERS.includes", JS))[2] == "leaveListed"
    plain = Unit(file="notes.txt", language="text", start_line=1, end_line=2, text="a\nb")
    assert enclosing_definition(plain, 1) is None


def test_enclosing_definition_honours_the_units_first_line() -> None:
    lines = APP.splitlines()
    start = line_of("def ping(")
    part = Unit(file="app.py", language="python", start_line=start, end_line=start + 2, text="\n".join(lines[start - 1:start + 2]))
    assert enclosing_definition(part, start + 2) == (start, start + 2, "ping")


# ------------------------------------------------------------------ the sceptic stays on its function


def claim() -> Hypothesis:
    entry = EntryPoint(unit_id="app.py", function="ping", line=line_of('host = request.args["host"]'),
                       input="the host query parameter", reason="route")
    flow = Flow(entry=entry, sink='subprocess.run("ping -c 1 " + host, shell=True)', sink_line=line_of("shell=True"))
    return Hypothesis(flow=flow, cwe="CWE-78", title="Command injection in ping", attacker_input="a host with shell characters",
                      impact="commands run")


SIBLING = {"line": line_of('["ping", "-c"'), "quote": 'return subprocess.run(["ping", "-c", "1", "--", host])'}
OWN = {"line": line_of("shell=True"), "quote": 'return subprocess.run("ping -c 1 " + host, shell=True)'}


def verdict_json(status: str, evidence: list[dict[str, Any]]) -> str:
    return json.dumps({"evidence": evidence, "reasoning": "r", "status": status, "confidence": 0.9})


def test_the_user_message_names_the_function_the_claim_is_about() -> None:
    model = ScriptedModel([verdict_json("confirmed", [OWN])])
    SkepticAgent(model).run(unit_of(), claim())
    user = model.calls[0][1]
    start = line_of("def ping(")
    assert f"The claim is about ping (lines {start}-{start + 2})" in user
    assert user.index("The claim is about") < user.index("<code ")


def test_a_refutation_quoting_only_another_function_is_asked_again() -> None:
    model = ScriptedModel([verdict_json("refuted", [SIBLING]), verdict_json("confirmed", [OWN])])
    verdict = SkepticAgent(model).run(unit_of(), claim())
    assert verdict.status == "confirmed" and [e.line for e in verdict.evidence] == [OWN["line"]]
    assert len(model.calls) == 2
    second = model.calls[1][1]
    assert f"line(s) {SIBLING['line']}" in second and "ping_list" in second and "different function" in second


def test_a_second_ruling_from_the_wrong_function_counts_as_uncertain() -> None:
    model = ScriptedModel([verdict_json("refuted", [SIBLING])] * 2)
    verdict = SkepticAgent(model).run(unit_of(), claim())
    assert verdict.status == "uncertain" and verdict.evidence == ()
    assert len(model.calls) == 2  # asked again once, never a third time


def test_a_confirmation_resting_only_on_another_function_is_not_a_confirmation() -> None:
    model = ScriptedModel([verdict_json("confirmed", [SIBLING])] * 2)
    assert SkepticAgent(model).run(unit_of(), claim()).status == "uncertain"


def test_stray_lines_are_dropped_but_a_ruling_with_its_own_lines_stands() -> None:
    model = ScriptedModel([verdict_json("refuted", [SIBLING, OWN])])
    verdict = SkepticAgent(model).run(unit_of(), claim())
    assert verdict.status == "refuted" and [e.line for e in verdict.evidence] == [OWN["line"]]
    assert len(model.calls) == 1


def test_lines_outside_any_function_are_not_strays() -> None:
    limit = {"line": line_of("LIMIT = 10"), "quote": "LIMIT = 10"}
    model = ScriptedModel([verdict_json("refuted", [limit])])
    verdict = SkepticAgent(model).run(unit_of(), claim())
    assert verdict.status == "refuted" and len(model.calls) == 1


def test_the_reply_shape_puts_evidence_and_reasoning_before_the_status() -> None:
    shape = next(line for line in SkepticAgent.SYSTEM.replace("\\\n", "").splitlines() if line.startswith('{"evidence": [{"line": 0'))
    assert shape.index('"evidence"') < shape.index('"reasoning"') < shape.index('"status"') < shape.index('"confidence"')
    assert SkepticAgent.MAX_TOKENS <= 800  # a runaway reply is cut early


# ------------------------------------------------------------------ one bad answer costs one lead


class Script:
    """Two entry points in one unit; the sceptic gives no usable answer for the first."""

    def __call__(self, system: str, user: str) -> str:
        if system.startswith(SurfaceAgent.SYSTEM):
            return json.dumps({"entry_points": [
                {"function": "ping", "line": line_of('host = request.args["host"]'), "input": "host", "reason": "route"},
                {"function": "render", "line": line_of('name = request.args["name"]'), "input": "name", "reason": "route"},
            ]})
        if system.startswith(TracerAgent.SYSTEM):
            if " in ping (" in user:
                return json.dumps({"flows": [{"sink": "subprocess.run", "sink_line": line_of("shell=True")}]})
            return json.dumps({"flows": [{"sink": "open", "sink_line": line_of("open(")}]})
        if system.startswith(HypothesisAgent.SYSTEM):
            return json.dumps({"vulnerable": True, "cwe": "CWE-22", "title": "A flaw"})
        if system.startswith(SkepticAgent.SYSTEM):
            if "in ping:" in user:
                return "} } } } }"
            return verdict_json("confirmed", [{"line": line_of("open("), "quote": 'return open("/srv/reports/" + name).read()'}])
        if system.startswith(ReporterAgent.SYSTEM):
            return json.dumps({"severity": "high", "description": "d", "reproduction": "r", "fix": "f"})
        raise AssertionError("unknown agent")


def test_a_step_with_no_usable_answer_loses_that_lead_only() -> None:
    result = Swarm(ScriptedModel(Script()), files={"app.py": APP}).scan([unit_of()])
    assert len(result.findings) == 1 and result.findings[0].file == "app.py"
    (error,) = result.errors
    assert error.startswith("app.py:") and f"flow to line {line_of('shell=True')}" in error and "JSON" in error
    assert result.stats["errors"] == 1 and result.stats["units"] == 1
    assert result.stats["entry_points"] == 2 and result.stats["confirmed"] == 1


# ------------------------------------------------------------------ retries leave the loop


class Recording:
    name = "recording"

    def __init__(self, replies: list[str]):
        self.replies = list(replies)
        self.temperatures: list[float] = []

    def complete(self, system: str, user: str, *, json_mode: bool = False, max_tokens: int = 2000,
                 temperature: float = 0.0) -> Completion:
        self.temperatures.append(temperature)
        return Completion(text=self.replies.pop(0))


def test_each_retry_samples_more_freely() -> None:
    model = Recording(["nope", "still nope", '{"ok": true}'])
    schema = {"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}
    assert ask_json(model, "s", "u", schema) == {"ok": True}
    assert model.temperatures[0] == 0.0
    assert 0.0 < model.temperatures[1] < model.temperatures[2] <= 1.0


# ------------------------------------------------------------------ a separate model for the verdict


ENV = {"ARAXY_BASE_URL": "http://127.0.0.1:9/v1", "ARAXY_MODEL": "small", "ARAXY_API_KEY": "k"}


def test_no_judge_unless_asked_for() -> None:
    args = build_parser().parse_args(["scan", "."])
    assert _load_judge(args, ENV) is None
    assert _load_judge(args, {**ENV, "ARAXY_JUDGE_MODEL": "  "}) is None


def test_judge_model_from_the_environment_and_the_flag() -> None:
    args = build_parser().parse_args(["scan", "."])
    assert _load_judge(args, {**ENV, "ARAXY_JUDGE_MODEL": "big"}).name == "big"
    args = build_parser().parse_args(["scan", ".", "--judge-model", "bigger"])
    assert _load_judge(args, {**ENV, "ARAXY_JUDGE_MODEL": "big"}).name == "bigger"


# ------------------------------------------------------------------ leads side by side, calls capped


def test_entry_points_are_followed_side_by_side_under_one_call_limit() -> None:
    import threading
    import time

    script = Script()
    lock = threading.Lock()
    state = {"now": 0, "peak": 0}

    def slow(system: str, user: str) -> str:
        with lock:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.02)
        with lock:
            state["now"] -= 1
        if system.startswith(SkepticAgent.SYSTEM) and "in ping:" in user:
            return verdict_json("confirmed", [OWN])
        return script(system, user)

    class Slow:  # ScriptedModel answers one call at a time, which would hide the parallelism
        name = "slow"

        def complete(self, system: str, user: str, **kwargs: Any) -> Completion:
            return Completion(text=slow(system, user))

    for limit, expected_peak in ((1, 1), (2, 2)):
        state.update(now=0, peak=0)
        result = Swarm(Slow(), files={"app.py": APP}, concurrency=limit).scan([unit_of()])
        assert state["peak"] == expected_peak  # two leads in one unit: parallel, but never over the limit
        assert len(result.findings) == 2 and result.errors == []
