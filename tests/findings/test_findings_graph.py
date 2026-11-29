"""Failing tests for proven defects in the claim graph engine (src/araxy/graph.py and how cli.py calls it).

Each test drives a public entry point (GraphSwarm, link, cli.main) with a scripted model and asserts what
a user would see. They fail today and pass once the named defect is fixed.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from araxy.budget import Budget
from araxy.chunker import chunk_file
from araxy.cli import main
from araxy.graph import DefenderAgent, FactAgent, Flow, GraphSwarm, Point, RulingAgent, link
from araxy.llm import LLMError, ScriptedModel
from araxy.review import SpotterAgent
from araxy.types import SourceFile, Unit

EXPLOIT: dict[str, Any] = {
    "rulings": [], "broken_hop": 0, "missed_protection": None, "verdict": "exploitable", "confidence": 0.9,
    "cwe": "CWE-78", "title": "Command injection", "attacker_input": "a shell string", "impact": "commands run",
}


def units_of(files: dict[str, str], language: str = "python") -> list[Unit]:
    return [u for path, text in files.items() for u in chunk_file(SourceFile(path, language, text))]


def at(files: dict[str, str], path: str, needle: str) -> int:
    return next(n for n, text in enumerate(files[path].splitlines(), 1) if needle in text)


def pt(files: dict[str, str], path: str, kind: str, name: str, needle: str, arg: int = -1) -> dict[str, Any]:
    quote = next(text.strip() for text in files[path].splitlines() if needle in text)
    out: dict[str, Any] = {"kind": kind, "name": name, "line": at(files, path, needle), "quote": quote}
    if arg >= 0:
        out["arg"] = arg
    return out


def scripted(facts: Any, defender: Any = None, ruling: Any = None) -> ScriptedModel:
    """facts(user) -> dict; defender(user) and ruling(user) -> dict, defaulting to no objections and 'exploitable'."""
    def reply(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM):
            return json.dumps(facts(user))
        if system.startswith(DefenderAgent.SYSTEM):
            return json.dumps(defender(user) if defender else {"objections": []})
        if system.startswith(RulingAgent.SYSTEM):
            return json.dumps(ruling(user) if ruling else EXPLOIT)
        raise AssertionError("unknown agent")
    return ScriptedModel(reply)


def hint_given(user: str) -> bool:
    return "stopped short" in user  # the second reading of a unit carries the orchestrator's correction


# ---------------------------------------------------------------- G1: the repair step


def test_G1a_repair_that_corrects_a_wrong_start_on_the_same_lines_is_used() -> None:
    """graph.py _dead_ends: a flow out of a "store" nothing writes (usually a local variable) is sent back to be corrected."""
    files = {"app.py": 'import os\n\n\ndef handler(request):\n    job = request.args["job"]\n    os.system("run " + job)\n'}
    sink = pt(files, "app.py", "sink", "os.system", 'os.system("run " + job)')

    def facts(user: str) -> dict[str, Any]:
        kind, name = ("external", "the job query parameter") if hint_given(user) else ("store", "job")
        return {"functions": [{"name": "handler", "params": ["request"], "flows": [
            {"from": pt(files, "app.py", kind, name, 'job = request.args["job"]'), "to": sink}]}]}

    model = scripted(facts)
    out = GraphSwarm(model, files=files).scan(units_of(files))
    assert out.result.stats["repaired_units"] == 1  # the correction was asked for
    assert [(f.file, f.line) for f in out.result.findings] == [("app.py", at(files, "app.py", "os.system"))]


def test_G1b_repair_keeps_a_second_parameter_flowing_to_the_same_sink() -> None:
    """graph.py _dead_ends hint: "Read it again and record the complete flows"; link(): a call continues at the matching parameter."""
    files = {"app.py": (
        'import os\n\n\ndef run(a, b):\n    os.system(a + b)\n\n\ndef handler(request):\n'
        '    x = request.args["x"]\n    run("ls", x)\n')}
    run_a = {"from": pt(files, "app.py", "param", "a", "def run(a, b):"), "to": pt(files, "app.py", "sink", "os.system", "os.system(a + b)")}
    run_b = {"from": pt(files, "app.py", "param", "b", "def run(a, b):"), "to": pt(files, "app.py", "sink", "os.system", "os.system(a + b)")}
    external = pt(files, "app.py", "external", "the x query parameter", 'request.args["x"]')
    to_run = pt(files, "app.py", "call", "run", 'run("ls", x)', 1)

    def facts(user: str) -> dict[str, Any]:
        if hint_given(user):  # the complete reading: both parameters reach the sink
            run_flows = [run_a, run_b]
            handler_flows = [{"from": external, "to": to_run}]
        else:  # first reading: parameter b is missed, and one flow stops at a library call
            run_flows = [run_a]
            handler_flows = [{"from": external, "to": to_run},
                             {"from": external, "to": pt(files, "app.py", "call", "x.strip", 'run("ls", x)', 0)}]
        return {"functions": [{"name": "run", "params": ["a", "b"], "flows": run_flows},
                              {"name": "handler", "params": ["request"], "flows": handler_flows}]}

    out = GraphSwarm(scripted(facts), files=files).scan(units_of(files))
    assert out.result.stats["repaired_units"] == 1
    assert [f.flow_line for f in out.result.findings] == [at(files, "app.py", 'request.args["x"]')]


# ---------------------------------------------------------------- G2: entry points that share a sink


def test_G2_two_assumed_entry_points_to_one_shared_sink_give_two_chains() -> None:
    """graph.py link() docstring: an assumed chain is skipped only "unless a verified path already reaches that sink"."""
    def flow(fid: str, file: str, fn: str, start: Point, end: Point, params: tuple[str, ...]) -> Flow:
        return Flow(id=fid, unit_id=file, file=file, function=fn, params=params, start=start, end=end, verified=True)

    route_a = flow("a", "routes.py", "route_a", Point("param", "name", 3, "def route_a(name):"),
                   Point("call", "helper", 4, "return helper(name)", arg=0), ("name",))
    route_b = flow("b", "routes.py", "route_b", Point("param", "name", 7, "def route_b(name):"),
                   Point("call", "helper", 8, "return helper(name)", arg=0), ("name",))
    helper = flow("h", "lib.py", "helper", Point("param", "cmd", 1, "def helper(cmd):"),
                  Point("sink", "os.system", 2, "os.system(cmd)"), ("cmd",))
    chains = link([route_a, route_b, helper])
    assert sorted(c.source.id for c in chains) == ["a", "b"]  # nothing verified reaches the sink, so each route is argued


# ---------------------------------------------------------------- G3: --review all


def test_G3_review_all_keeps_two_distinct_graph_routes_into_one_line(tmp_path: Path) -> None:
    """cli.py:393 "two routes into one dangerous line are two findings"; GraphSwarm: "Each distinct (start, end) pair is its own finding"."""
    routes = ('from lib import helper\n\n\ndef route_a(request):\n    name = request.args["a"]\n    return helper(name)\n\n\n'
              'def route_b(request):\n    name = request.args["b"]\n    return helper(name)\n')
    lib = 'import os\n\n\ndef helper(cmd):\n    return os.system("run " + cmd)\n'
    files = {"routes.py": routes, "lib.py": lib}

    def reply(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM):
            if 'file="routes.py"' in user:
                return json.dumps({"functions": [
                    {"name": "route_a", "params": ["request"], "flows": [{
                        "from": pt(files, "routes.py", "external", "the a parameter", 'request.args["a"]'),
                        "to": {"kind": "call", "name": "helper", "arg": 0, "line": 6, "quote": "return helper(name)"}}]},
                    {"name": "route_b", "params": ["request"], "flows": [{
                        "from": pt(files, "routes.py", "external", "the b parameter", 'request.args["b"]'),
                        "to": {"kind": "call", "name": "helper", "arg": 0, "line": 11, "quote": "return helper(name)"}}]}]})
            return json.dumps({"functions": [{"name": "helper", "params": ["cmd"], "flows": [{
                "from": pt(files, "lib.py", "param", "cmd", "def helper(cmd):"),
                "to": pt(files, "lib.py", "sink", "os.system", 'os.system("run " + cmd)')}]}]})
        if system.startswith(DefenderAgent.SYSTEM):
            return json.dumps({"objections": []})
        if system.startswith(RulingAgent.SYSTEM):
            return json.dumps(EXPLOIT)
        if system.startswith(SpotterAgent.SYSTEM):
            return json.dumps({"defects": [], "needs": []})
        raise AssertionError("unknown agent: " + system[:60])

    repo = tmp_path / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args: str) -> None:
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-C", str(repo), *args],
                       check=True, capture_output=True, env=env)

    git("init", "-q", "-b", "main")
    (repo / "README").write_text("x\n")
    git("add", ".")
    git("commit", "-qm", "base")
    git("checkout", "-q", "-b", "feat")
    for path, text in files.items():
        (repo / path).write_text(text)
    git("add", ".")
    git("commit", "-qm", "head")

    def report(review: str) -> list[tuple[str, int, int]]:
        target = tmp_path / f"report-{review}.json"
        main(["pr", str(repo), "--base", "main", "--engine", "graph", "--review", review, "--format", "json",
              "--output", str(target), "-q", "--fail-on", "never"], model=ScriptedModel(reply))
        return sorted((f["file"], f["line"], f["flow_line"]) for f in json.loads(target.read_text())["findings"])

    expected = [("lib.py", 5, 5), ("lib.py", 5, 10)]
    assert report("security") == expected  # the graph engine alone reports both routes
    assert report("all") == expected  # adding the bug review must not merge them


# ---------------------------------------------------------------- G4: PHP echo


def test_G4_php_echo_of_request_input_is_a_sink_and_yields_a_finding() -> None:
    """graph.py FactAgent.SYSTEM lists "HTML output" as a sink; bench/apps/php-shop/GROUND_TRUTH.json plants `echo '<h2>Results for ' . $term`."""
    php = '<?php\n$q = $_GET[\'q\'];\necho "<h1>Results for " . $q . "</h1>";\n'
    files = {"search.php": php}

    def facts(user: str) -> dict[str, Any]:
        return {"functions": [{"name": "page", "params": [], "flows": [{
            "from": pt(files, "search.php", "external", "the q query parameter", "$q = $_GET['q'];"),
            "to": pt(files, "search.php", "sink", "echo", 'echo "<h1>Results for " . $q . "</h1>";')}]}]}

    model = scripted(facts, ruling=lambda user: {**EXPLOIT, "cwe": "CWE-79", "title": "Reflected XSS"})
    out = GraphSwarm(model, files=files).scan(units_of(files, "php"))
    assert [(f.file, f.line, f.cwe) for f in out.result.findings] == [("search.php", 3, "CWE-79")]


# ---------------------------------------------------------------- G5: genuine defences reach the judge


def test_G5_genuine_defences_phrased_with_no_escaping_needed_reach_the_judge() -> None:
    """README step 3: Araxy drops an objection that "states that a check is missing"; these state that the protection is present."""
    files = {"app.py": 'import os\n\n\ndef handler(request):\n    n = int(request.args["n"])\n    return os.system("run %d" % n)\n'}
    reasons = {
        "conversion": "The value is converted to an int on line 5, so no string escaping is needed and no shell text can get in.",
        "allow-list": "Only the three allow-listed values reach the call, so no attacker string is ever accepted by the check.",
        "path-check": "The path is resolved and checked against the base folder, so it cannot escape and there is no way around the check.",
    }

    def facts(user: str) -> dict[str, Any]:
        return {"functions": [{"name": "handler", "params": ["request"], "flows": [{
            "from": pt(files, "app.py", "external", "the n query parameter", 'n = int(request.args["n"])'),
            "to": pt(files, "app.py", "sink", "os.system", 'return os.system("run %d" % n)')}]}]}

    def ruling(user: str) -> dict[str, Any]:
        if "(the defence found no objection)" in user:  # the judge only sees a defence that survived the filter
            return EXPLOIT
        return {**EXPLOIT, "rulings": [{"n": 1, "effect": "blocks_attack", "why": "The line really protects the call."}],
                "verdict": "protected"}

    wrongly_reported = []
    for kind, reason in reasons.items():
        def defender(user: str, kind: str = kind, reason: str = reason) -> dict[str, Any]:
            return {"objections": [{"hop": 1, "line": 5, "quote": 'n = int(request.args["n"])', "kind": kind, "reason": reason}]}

        out = GraphSwarm(scripted(facts, defender, ruling), files=files).scan(units_of(files))
        if out.result.findings:
            wrongly_reported.append(kind)
    assert wrongly_reported == []  # a defence the judge never saw cannot stop a report


# ---------------------------------------------------------------- G6: methods


def test_G6_method_call_with_self_in_params_links_handler_to_service_run() -> None:
    """README step 2: chains link "through calls to the matching parameter"; the fact prompt asks for parameter names "in order"."""
    files = {"app.py": (
        'import os\n\n\nclass Service:\n    def run(self, cmd):\n        os.system("run " + cmd)\n\n\n'
        'def handler(request, svc):\n    name = request.args["name"]\n    svc.run(name)\n')}

    def facts(user: str) -> dict[str, Any]:
        return {"functions": [
            {"name": "Service.run", "params": ["self", "cmd"], "flows": [{
                "from": pt(files, "app.py", "param", "cmd", "def run(self, cmd):"),
                "to": pt(files, "app.py", "sink", "os.system", 'os.system("run " + cmd)')}]},
            {"name": "handler", "params": ["request", "svc"], "flows": [{
                "from": pt(files, "app.py", "external", "the name query parameter", 'request.args["name"]'),
                "to": pt(files, "app.py", "call", "svc.run", "svc.run(name)", 0)}]}]}

    out = GraphSwarm(scripted(facts), files=files).scan(units_of(files))
    assert [(f.line, f.flow_line, f.confidence >= 0.6) for f in out.result.findings] == [
        (at(files, "app.py", "os.system"), at(files, "app.py", 'request.args["name"]'), True)]


# ---------------------------------------------------------------- G7: the description


def test_G7_description_keeps_the_case_of_the_input_name() -> None:
    """graph.py _finding: the trace names the input as recorded ("the X-Forwarded-For header"); the description must name it the same way."""
    files = {"app.py": 'import os\n\n\ndef handler(request):\n    user = request.headers["X-Forwarded-For"]\n    os.system("run " + user)\n'}

    def facts(user: str) -> dict[str, Any]:
        return {"functions": [{"name": "handler", "params": ["request"], "flows": [{
            "from": pt(files, "app.py", "external", "the X-Forwarded-For header", 'request.headers["X-Forwarded-For"]'),
            "to": pt(files, "app.py", "sink", "os.system", 'os.system("run " + user)')}]}]}

    out = GraphSwarm(scripted(facts), files=files).scan(units_of(files))
    (finding,) = out.result.findings
    assert "X-Forwarded-For" in finding.trace[0]  # what was recorded
    assert "X-Forwarded-For" in finding.description


# ---------------------------------------------------------------- G8: the unit count


def test_G8_units_stat_counts_only_units_a_model_looked_at_when_the_budget_turned_some_away() -> None:
    """swarm.py:180 "units counts units a model actually looked at, not ones the budget turned away"; report_md labels it "Units reviewed"."""
    files = {"a.py": "def a(x):\n    return x\n", "b.py": "def b(y):\n    return y\n", "c.py": "def c(z):\n    return z\n"}
    model = scripted(lambda user: {"functions": []})
    out = GraphSwarm(model, files=files, budget=Budget(max_calls=1), concurrency=1).scan(units_of(files))
    assert out.result.budget_exhausted and out.result.stats["llm_calls"] == 1
    assert out.result.stats["units_total"] == 3
    assert out.result.stats["units"] == 1


# ---------------------------------------------------------------- G9: a failed repair


def test_G9_a_failed_repair_read_is_reported_in_errors() -> None:
    """graph.py GraphSwarm docstring: "One failing step loses that unit's facts or that chain, never the scan"; every other failed step is recorded in errors."""
    files = {"app.py": 'import os\n\n\ndef handler(request):\n    job = request.args["job"]\n    os.system("run " + job)\n'}

    def reply(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM):
            if hint_given(user):
                raise LLMError("server down during the second reading")
            return json.dumps({"functions": [{"name": "handler", "params": ["request"], "flows": [{
                "from": pt(files, "app.py", "store", "job", 'job = request.args["job"]'),
                "to": pt(files, "app.py", "sink", "os.system", 'os.system("run " + job)')}]}]})
        return json.dumps({"objections": []})

    out = GraphSwarm(ScriptedModel(reply), files=files).scan(units_of(files))
    assert out.result.stats["repaired_units"] == 1  # a second reading was attempted, and failed
    assert out.result.errors != []
