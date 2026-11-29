"""Tests for araxy.swarm: the pipeline over many units, with scripted specialists."""
from __future__ import annotations

import json
import re
import threading
from typing import Any

import pytest

from araxy.agents.hypothesis import HypothesisAgent
from araxy.agents.reporter import ReporterAgent
from araxy.agents.skeptic import SkepticAgent
from araxy.agents.surface import SurfaceAgent
from araxy.agents.tracer import TracerAgent
from araxy.budget import Budget
from araxy.chunker import chunk_file
from araxy.llm import LLMError, ScriptedModel
from araxy.swarm import Swarm
from araxy.symbols import SymbolIndex
from araxy.types import SourceFile, Unit

APP = """import os
from helpers import shell


def run(request):
    cmd = request.args["cmd"]
    os.system(cmd)


def filler(a, b):
    # Keeps proxy far enough from run that dedupe's line slack does not merge the two flaws.
    total = a + b
    total *= 2
    total -= 1
    return total


def proxy(request):
    target = request.args["t"]
    return shell(target)
"""
HELPERS = """import subprocess


def shell(text):
    return subprocess.run(text, shell=True)
"""
FILES = {"app.py": APP, "helpers.py": HELPERS}
SOURCES = [SourceFile(p, "python", t) for p, t in FILES.items()]


def line_of(path: str, needle: str) -> int:
    return next(n for n, line in enumerate(FILES[path].splitlines(), 1) if needle in line)


class Script:
    """Scripted specialists. Settings change what the sceptic or others say."""

    def __init__(self, **settings: Any):
        self.settings = settings
        self.lock = threading.Lock()

    def __call__(self, system: str, user: str) -> str:
        unit = re.search(r'<code file="([^"]+)" lines="(\d+)-(\d+)"', user)
        assert unit
        path = unit.group(1)
        if system.startswith(SurfaceAgent.SYSTEM):
            if path != "app.py":
                return json.dumps({"entry_points": []})
            if self.settings.get("surface_fails"):
                return "not json"
            return json.dumps({"entry_points": [
                {"function": "run", "line": line_of("app.py", 'args["cmd"]'), "input": "cmd", "reason": "route"},
                {"function": "proxy", "line": line_of("app.py", 'args["t"]'), "input": "t", "reason": "route"},
            ]})
        if system.startswith(TracerAgent.SYSTEM):
            if " in run (" in user:
                return json.dumps({"flows": [{"sink": "os.system(cmd)", "sink_line": line_of("app.py", "os.system")}]})
            if '<context symbol="shell"' not in user:
                return json.dumps({"flows": [], "needs": ["shell"]})
            return json.dumps({"flows": [{"sink": "subprocess.run", "sink_line": line_of("helpers.py", "subprocess.run(")}]})
        if system.startswith(HypothesisAgent.SYSTEM):
            fn = "run" if " in run (" in user else "proxy"
            return json.dumps({"vulnerable": True, "cwe": "78", "title": f"Command injection in {fn}"})
        if system.startswith(SkepticAgent.SYSTEM):
            if "in run:" in user:
                quote = self.settings.get("run_quote", "os.system(cmd)")
                return json.dumps({"status": self.settings.get("run_status", "confirmed"), "reasoning": "r",
                                   "confidence": self.settings.get("run_confidence", 0.9),
                                   "evidence": [{"line": line_of("app.py", "os.system"), "quote": quote}]})
            return json.dumps({"status": "confirmed", "reasoning": "r", "confidence": 0.8, "evidence": [
                {"line": line_of("helpers.py", "subprocess.run("), "quote": "return subprocess.run(text, shell=True)"},
                {"line": line_of("app.py", "return shell"), "quote": "return shell(target)"}]})
        if system.startswith(ReporterAgent.SYSTEM):
            return json.dumps({"severity": "high", "description": "d", "reproduction": "r", "fix": "f"})
        raise AssertionError("unknown agent")


def units() -> list[Unit]:
    return [u for s in SOURCES for u in chunk_file(s)]


def swarm(script: Script, **kwargs: Any) -> tuple[Swarm, ScriptedModel]:
    model = ScriptedModel(script)
    kwargs.setdefault("symbols", SymbolIndex(SOURCES))
    return Swarm(model, files=FILES, **kwargs), model


def test_full_pipeline_finds_both_flaws() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    s, model = swarm(Script(), on_event=lambda k, d: events.append((k, d)))
    result = s.scan(units())
    # Both are high; run's verdict is more confident (0.9 against 0.8), so it ranks first.
    assert [(f.id, f.title, f.file, f.line) for f in result.findings] == [
        ("ARX-001", "Command injection in run", "app.py", line_of("app.py", "os.system")),
        ("ARX-002", "Command injection in proxy", "app.py", line_of("app.py", "return shell")),
    ]
    assert {f.cwe for f in result.findings} == {"CWE-78"}
    proxy = next(f for f in result.findings if "proxy" in f.title)
    assert ("helpers.py", line_of("helpers.py", "subprocess.run(")) in {(e.file, e.line) for e in proxy.evidence}
    stats = result.stats
    assert stats["units"] == len(units())
    assert (stats["entry_points"], stats["flows"], stats["hypotheses"], stats["confirmed"]) == (2, 2, 2, 2)
    assert stats["refuted"] == stats["uncertain"] == stats["dropped_evidence"] == stats["errors"] == 0
    assert stats["llm_calls"] == len(model.calls) and stats["prompt_tokens"] > 0
    assert result.errors == [] and result.budget_exhausted is False
    kinds = [k for k, _ in events]
    assert kinds.count("unit_start") == kinds.count("unit_done") == len(units())
    assert kinds.count("finding") == 2
    assert all(isinstance(d["unit_id"], str) for _, d in events)


def test_findings_are_ranked_deterministically() -> None:
    first = [f.to_dict() for f in swarm(Script(), concurrency=1)[0].scan(units()).findings]
    for _ in range(3):
        assert [f.to_dict() for f in swarm(Script(), concurrency=8)[0].scan(units()).findings] == first


def test_without_symbols_the_helper_is_not_followed() -> None:
    result = swarm(Script(), symbols=None)[0].scan(units())
    assert [f.title for f in result.findings] == ["Command injection in run"]


def test_context_rounds_are_bounded() -> None:
    s, model = swarm(Script(), max_context_rounds=0)
    assert [f.title for f in s.scan(units()).findings] == ["Command injection in run"]
    s, _ = swarm(Script(), max_context_snippets=0)
    assert [f.title for f in s.scan(units()).findings] == ["Command injection in run"]


@pytest.mark.parametrize(
    ("settings", "counter"),
    [({"run_status": "refuted"}, "refuted"), ({"run_status": "uncertain"}, "uncertain"),
     ({"run_confidence": 0.59}, "uncertain"), ({"run_quote": "os.system(totally_invented)"}, "uncertain")],
)
def test_unconfirmed_hypotheses_are_counted_not_reported(settings: dict[str, Any], counter: str) -> None:
    result = swarm(Script(**settings))[0].scan(units())
    assert [f.title for f in result.findings] == ["Command injection in proxy"]
    assert result.stats[counter] == 1 and result.stats["confirmed"] == 1
    if "run_quote" in settings:
        assert result.stats["dropped_evidence"] == 1


def test_min_confidence_is_inclusive() -> None:
    result = swarm(Script(run_confidence=0.6))[0].scan(units())
    assert len(result.findings) == 2


def test_one_failing_unit_does_not_stop_the_scan() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    s, _ = swarm(Script(surface_fails=True), on_event=lambda k, d: events.append((k, d)))
    result = s.scan(units())
    assert result.findings == []
    (error,) = result.errors
    assert error.startswith("app.py:") and "JSON" in error
    # the failed unit is an error, not a reviewed unit
    assert result.stats["errors"] == 1
    assert result.stats["units"] == len(units()) - 1 and result.stats["units_total"] == len(units())
    assert [d["message"] for k, d in events if k == "error"] == [error]


def test_budget_exhaustion_stops_new_work() -> None:
    budget = Budget(max_calls=1)
    s, model = swarm(Script(), budget=budget, concurrency=1)
    result = s.scan(units())
    assert result.budget_exhausted is True
    assert len(model.calls) == 1
    assert result.stats["llm_calls"] == 1


def test_models_map_routes_steps() -> None:
    script = Script()
    main = ScriptedModel(script)
    sceptic = ScriptedModel(script)
    result = Swarm(main, files=FILES, symbols=SymbolIndex(SOURCES), models={"skeptic": sceptic}).scan(units())
    assert len(result.findings) == 2
    assert sceptic.calls and all(system.startswith(SkepticAgent.SYSTEM) for system, _ in sceptic.calls)
    assert not any(system.startswith(SkepticAgent.SYSTEM) for system, _ in main.calls)


def test_bad_arguments() -> None:
    with pytest.raises(ValueError):
        Swarm(ScriptedModel([]), files={}, models={"judge": ScriptedModel([])})
    with pytest.raises(ValueError):
        Swarm(ScriptedModel([]), files={}, concurrency=0)


def test_empty_scan() -> None:
    result = Swarm(ScriptedModel([]), files={}).scan([])
    assert result.findings == [] and result.errors == [] and result.stats["units"] == 0


def test_broken_event_handler_does_not_stop_the_scan() -> None:
    def boom(kind: str, data: dict[str, Any]) -> None:
        raise RuntimeError("printer broke")

    assert len(swarm(Script(), on_event=boom)[0].scan(units()).findings) == 2


def test_model_errors_raised_directly_are_per_unit() -> None:
    def fn(system: str, user: str) -> str:
        raise LLMError("server down")

    result = Swarm(ScriptedModel(fn), files=FILES).scan(units())
    assert len(result.errors) == len(units())
    assert all("server down" in e for e in result.errors)


# --- review fixes -------------------------------------------------------------------------------


def test_an_unexpected_exception_in_one_unit_does_not_discard_the_scan() -> None:
    script = Script()

    def flaky(system: str, user: str) -> str:
        if system.startswith(SurfaceAgent.SYSTEM) and '<code file="helpers.py"' in user:
            raise OverflowError("int too large to convert to float")
        return script(system, user)

    model = ScriptedModel(flaky)
    result = Swarm(model, files=FILES, symbols=SymbolIndex(SOURCES)).scan(units())
    assert len(result.findings) == 2
    (error,) = result.errors
    assert error.startswith("helpers.py:") and "unexpected OverflowError" in error
    assert result.stats["errors"] == 1


def test_budget_running_out_at_the_reporter_keeps_the_confirmed_finding() -> None:
    # surface, tracer, hypothesis, sceptic: four calls; the reporter would be the fifth
    s, model = swarm(Script(), budget=Budget(max_calls=4), concurrency=1)
    result = s.scan(units())
    assert len(model.calls) == 4
    assert result.budget_exhausted is True
    (finding,) = result.findings
    assert finding.title == "Command injection in run" and finding.severity == "medium"
    assert result.stats["confirmed"] == 1


def test_units_the_budget_turned_away_are_not_counted_as_reviewed() -> None:
    s, _ = swarm(Script(), budget=Budget(max_calls=1), concurrency=8)
    result = s.scan(units())
    assert result.stats["units"] == 1
    assert result.stats["units_total"] == len(units())


def test_a_finding_whose_evidence_is_all_in_another_file_points_at_that_file() -> None:
    class HelperOnly(Script):
        def __call__(self, system: str, user: str) -> str:
            if system.startswith(SkepticAgent.SYSTEM) and "in run:" not in user:
                return json.dumps({"status": "confirmed", "reasoning": "r", "confidence": 0.8, "evidence": [
                    {"line": line_of("helpers.py", "subprocess.run("), "quote": "return subprocess.run(text, shell=True)"}]})
            return super().__call__(system, user)

    result = swarm(HelperOnly())[0].scan(units())
    proxy = next(f for f in result.findings if f.title == "Command injection in proxy")
    assert (proxy.file, proxy.line) == ("helpers.py", line_of("helpers.py", "subprocess.run("))
    assert proxy.line <= len(FILES[proxy.file].splitlines())
    # the flow itself still runs through the unit that was reviewed
    assert proxy.flow_file == "app.py" and proxy.flow_line == line_of("app.py", 'args["t"]')


def test_findings_carry_the_span_from_entry_point_to_sink() -> None:
    result = swarm(Script())[0].scan(units())
    run = next(f for f in result.findings if f.title == "Command injection in run")
    assert run.flow_file == "app.py"
    assert (run.flow_line, run.flow_end_line) == (line_of("app.py", 'args["cmd"]'), line_of("app.py", "os.system"))


def test_entry_points_past_the_cap_make_the_scan_incomplete() -> None:
    # F22: entry points the surface step cuts off must not pass for a complete review.
    inner = Script()
    line = line_of("app.py", 'args["cmd"]')

    def reply(system: str, user: str) -> str:
        if system.startswith(SurfaceAgent.SYSTEM) and 'file="app.py"' in user:
            return json.dumps({"entry_points": [
                {"function": "run", "line": line, "input": f"p{k}", "reason": "route"} for k in range(14)
            ]})
        return inner(system, user)

    result = Swarm(ScriptedModel(reply), files=FILES, symbols=SymbolIndex(SOURCES)).scan(units())
    assert any("entry points past the first" in e for e in result.errors)
