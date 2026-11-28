"""Tests for araxy.graph: facts, linking them into chains, the defence, the ruling and the outcome."""
from __future__ import annotations

import json
from typing import Any

import pytest

from araxy.chunker import chunk_file
from araxy.graph import (
    Chain,
    DefenderAgent,
    FactAgent,
    Flow,
    GraphSwarm,
    Guard,
    Objection,
    Point,
    RulingAgent,
    _halves,
    link,
)
from araxy.llm import LLMError, ScriptedModel
from araxy.types import SourceFile, Unit

ROUTES = '''from store import save_note, run_report


def add_note(request):
    text = request.form["text"]
    save_note(text)


def report(request):
    name = request.args["name"]
    return run_report(name)


def report_checked(request):
    name = request.args["name"]
    if name not in ("daily", "weekly"):
        raise ValueError("unknown report")
    return run_report(name)
'''
STORE = '''import subprocess


def save_note(text):
    db.execute("INSERT INTO notes (body) VALUES (?)", (text,))


def latest_note():
    return db.execute("SELECT body FROM notes ORDER BY id DESC").fetchone()[0]


def run_report(name):
    return subprocess.run("report --name " + name, shell=True)


def digest():
    body = latest_note()
    return subprocess.run("mail -s " + body, shell=True)
'''
FILES = {"routes.py": ROUTES, "store.py": STORE}


def line(path: str, needle: str) -> int:
    return next(n for n, text in enumerate(FILES[path].splitlines(), 1) if needle in text)


def units() -> list[Unit]:
    return [u for path, text in FILES.items() for u in chunk_file(SourceFile(path, "python", text))]


def point(path: str, kind: str, name: str, needle: str, arg: int = -1) -> dict[str, Any]:
    quote = next(text.strip() for text in FILES[path].splitlines() if needle in text)
    out: dict[str, Any] = {"kind": kind, "name": name, "line": line(path, needle), "quote": quote}
    if arg >= 0:
        out["arg"] = arg
    return out


def facts_for(path: str) -> dict[str, Any]:
    if path == "routes.py":
        return {"functions": [
            {"name": "add_note", "params": ["request"], "flows": [
                {"from": point(path, "external", "the text form field", 'request.form["text"]'),
                 "to": point(path, "call", "save_note", "save_note(text)", 0), "guards": []}]},
            {"name": "report", "params": ["request"], "flows": [
                {"from": point(path, "external", "the name query parameter", 'name = request.args["name"]'),
                 "to": point(path, "call", "run_report", "return run_report(name)", 0), "guards": []}]},
            {"name": "report_checked", "params": ["request"], "flows": [
                {"from": {"kind": "external", "name": "the name query parameter", "line": 15, "quote": 'name = request.args["name"]'},
                 "to": {"kind": "call", "name": "run_report", "arg": 0, "line": 18, "quote": "return run_report(name)"},
                 "guards": [{"line": 16, "quote": 'if name not in ("daily", "weekly"):', "what": "allow-list"}]}]},
        ]}
    return {"functions": [
        {"name": "save_note", "params": ["text"], "flows": [
            {"from": point(path, "param", "text", "def save_note"), "to": point(path, "store", "the notes table", "INSERT INTO notes"), "guards": []}]},
        {"name": "latest_note", "params": [], "flows": [
            {"from": point(path, "store", "notes", "SELECT body FROM notes"), "to": {"kind": "return", "line": line(path, "SELECT body"), "quote": 'return db.execute("SELECT body FROM notes ORDER BY id DESC").fetchone()[0]'}, "guards": []}]},
        {"name": "run_report", "params": ["name"], "flows": [
            {"from": point(path, "param", "name", "def run_report"), "to": point(path, "sink", "subprocess.run", "report --name"), "guards": []}]},
        {"name": "digest", "params": [], "flows": [
            {"from": point(path, "result", "latest_note", "body = latest_note()"), "to": point(path, "sink", "subprocess.run", "mail -s"), "guards": []}]},
    ]}


class Script:
    """Scripted specialists for the two-file app above."""

    def __init__(self, **settings: Any):
        self.settings = settings
        self.calls: list[str] = []

    def __call__(self, system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM):
            self.calls.append("facts")
            path = "routes.py" if 'file="routes.py"' in user else "store.py"
            if self.settings.get("facts_fail") == path and "lines=\"1-18\"" in user:
                return "not json"
            return json.dumps(facts_for(path))
        if system.startswith(DefenderAgent.SYSTEM):
            self.calls.append("defender")
            if "report_checked" in user:
                return json.dumps({"objections": [{"hop": 1, "line": 16, "quote": 'if name not in ("daily", "weekly"):',
                                                   "kind": "allow-list", "reason": "Only two fixed report names get through."}]})
            return json.dumps({"objections": self.settings.get("objections", [])})
        if system.startswith(RulingAgent.SYSTEM):
            self.calls.append("ruling")
            if "report_checked" in user:
                return json.dumps({"rulings": [{"n": 1, "effect": "blocks_attack", "why": "The allow-list is before the call."}],
                                   "broken_hop": 0, "missed_protection": None, "verdict": "protected", "confidence": 0.9})
            return json.dumps({"rulings": self.settings.get("rulings", []), "broken_hop": 0, "missed_protection": None,
                               "verdict": self.settings.get("verdict", "exploitable"), "confidence": 0.9,
                               "cwe": "CWE-78", "title": "Command injection", "attacker_input": "a name with shell characters",
                               "impact": "commands run"})
        raise AssertionError("unknown agent")


def scan(**settings: Any) -> tuple[Any, Script]:
    script = Script(**settings)
    return GraphSwarm(ScriptedModel(script), files=FILES).scan(units()), script


# ---------------------------------------------------------------- linking: plain code, no model


def flow(fid: str, file: str, fn: str, start: Point, end: Point, params: tuple[str, ...] = ()) -> Flow:
    return Flow(id=fid, unit_id=file, file=file, function=fn, params=params, start=start, end=end, verified=True)


def test_link_follows_a_call_to_the_matching_parameter() -> None:
    a = flow("a", "x.py", "handler", Point("external", "q", 1, "q"), Point("call", "helper", 2, "helper(1, q)", arg=1))
    wrong = flow("b", "x.py", "helper", Point("param", "first", 5, "def"), Point("sink", "eval", 6, "eval"), ("first", "second"))
    right = flow("c", "x.py", "helper", Point("param", "second", 5, "def"), Point("sink", "exec", 7, "exec"), ("first", "second"))
    (chain,) = link([a, wrong, right])
    assert [f.id for f in chain.flows] == ["a", "c"] and not chain.assumed


def test_link_follows_return_values_and_stores() -> None:
    read = flow("r", "x.py", "fetch", Point("external", "body", 1, "b"), Point("return", "", 2, "return b"))
    use = flow("u", "x.py", "job", Point("result", "self.fetch", 5, "x = self.fetch()"), Point("store", "the `jobs` table", 6, "ins"))
    load = flow("l", "y.py", "worker", Point("store", "jobs", 3, "sel"), Point("sink", "os.system", 4, "os.system"))
    (chain,) = link([read, use, load])
    assert [f.id for f in chain.flows] == ["r", "u", "l"]


def test_link_treats_an_uncalled_function_as_an_assumed_entry_point() -> None:
    lonely = flow("p", "x.py", "cmd_search", Point("param", "args", 1, "def"), Point("sink", "db.execute", 2, "q"), ("args",))
    (chain,) = link([lonely])
    assert chain.assumed
    caller = flow("c", "x.py", "main", Point("external", "argv", 9, "argv"), Point("call", "cmd_search", 10, "cmd_search(a)", arg=0))
    chains = link([lonely, caller])
    assert [c.assumed for c in chains] == [False]  # a verified path to that sink makes the assumption unnecessary


def test_link_stops_at_cycles_and_at_the_hop_limit() -> None:
    a = flow("a", "x.py", "f", Point("external", "q", 1, "q"), Point("call", "g", 2, "g(q)", arg=0))
    g = flow("g", "x.py", "g", Point("param", "v", 3, "def g"), Point("call", "f2", 4, "f2(v)", arg=0), ("v",))
    f2 = flow("f2", "x.py", "f2", Point("param", "v", 5, "def f2"), Point("call", "g", 6, "g(v)", arg=0), ("v",))
    assert link([a, g, f2]) == []
    sink = flow("s", "x.py", "f2", Point("param", "v", 5, "def f2"), Point("sink", "eval", 7, "eval(v)"), ("v",))
    assert len(link([a, g, sink])) == 1 and link([a, g, sink], max_hops=2) == []


def test_link_prefers_a_function_of_the_same_name_in_the_same_file() -> None:
    a = flow("a", "x.py", "f", Point("external", "q", 1, "q"), Point("call", "run", 2, "run(q)", arg=0))
    local = flow("l", "x.py", "run", Point("param", "v", 3, "def"), Point("sink", "eval", 4, "eval"), ("v",))
    other = flow("o", "y.py", "run", Point("param", "v", 3, "def"), Point("sink", "exec", 4, "exec"), ("v",))
    (chain,) = [c for c in link([a, local, other]) if not c.assumed]
    assert chain.sink.id == "l"


# ---------------------------------------------------------------- the fact agent


def fact_unit() -> Unit:
    return next(u for u in units() if u.file == "store.py")


def test_fact_agent_keeps_known_kinds_inside_the_unit_and_drops_logging() -> None:
    reply = {"functions": [{"name": "run_report", "params": ["name"], "flows": [
        {"from": {"kind": "param", "name": "name", "line": 12, "quote": "def run_report(name):"},
         "to": {"kind": "sink", "name": "subprocess.run", "line": 13, "quote": "x"}},
        {"from": {"kind": "param", "name": "name", "line": 12, "quote": "def run_report(name):"},
         "to": {"kind": "sink", "name": "logger.info", "line": 13, "quote": "x"}},
        {"from": {"kind": "telepathy", "name": "name", "line": 12, "quote": "q"}, "to": {"kind": "sink", "name": "eval", "line": 13, "quote": "x"}},
        {"from": {"kind": "param", "name": "name", "line": 999, "quote": "q"}, "to": {"kind": "sink", "name": "eval", "line": 13, "quote": "x"}},
    ]}]}
    names: set[str] = set()
    flows = FactAgent(ScriptedModel([json.dumps(reply)])).run(fact_unit(), names=names)
    assert [(f.end.name, f.id) for f in flows] == [("subprocess.run", "store.py:1-18#1")]
    assert names == {"run_report"}


def test_fact_agent_passes_a_hint_before_the_code() -> None:
    model = ScriptedModel([json.dumps({"functions": []})])
    FactAgent(model).run(fact_unit(), hint="line 5 is a library call")
    user = model.calls[0][1]
    assert user.index("line 5 is a library call") < user.index("<code ")


def test_fact_prompt_names_every_kind_and_shows_valid_example() -> None:
    for word in ("external", "param", "result", "store", "sink", "call", "return", "guards"):
        assert f'"{word}"' in FactAgent.SYSTEM
    assert "Writing to a log is not a sink" in FactAgent.SYSTEM


# ---------------------------------------------------------------- defence and ruling


def one_chain() -> tuple[dict[str, Unit], Chain]:
    by_id = {u.id: u for u in units()}
    unit = next(u for u in units() if u.file == "store.py")
    f = Flow(id="s#1", unit_id=unit.id, file="store.py", function="run_report", params=("name",),
             start=Point("param", "name", line("store.py", "def run_report"), "def run_report(name):"),
             end=Point("sink", "subprocess.run", line("store.py", "report --name"), 'return subprocess.run("report --name " + name, shell=True)'),
             guards=(Guard(3, "x", "none"),), verified=True)
    return by_id, Chain((f,), assumed=True)


@pytest.mark.parametrize("item", [
    {"hop": 1, "line": 13, "quote": "x = 1", "reason": "No validation of the name before the shell command."},
    {"hop": 1, "line": 13, "quote": "x = 1", "kind": "no-shell", "reason": "The command runs in a shell, allowing an attacker to inject commands."},
    {"hop": 1, "line": 13, "quote": "x = 1", "kind": "vibes", "reason": "It is fine."},
    {"hop": 1, "line": 13, "quote": "", "kind": "validation", "reason": "It is checked."},
])
def test_defender_drops_objections_that_are_not_protections(item: dict[str, Any]) -> None:
    by_id, chain = one_chain()
    assert DefenderAgent(ScriptedModel([json.dumps({"objections": [item]})])).run(by_id, chain) == []


def test_defender_keeps_a_named_protection_and_says_when_the_entry_is_assumed() -> None:
    by_id, chain = one_chain()
    model = ScriptedModel([json.dumps({"objections": [
        {"hop": 1, "line": 13, "quote": "x", "kind": "allow-list", "reason": "Only fixed names get through."}]})])
    (objection,) = DefenderAgent(model).run(by_id, chain)
    assert objection.kind == "allow-list" and objection.file == "store.py" and not objection.verified
    user = model.calls[0][1]
    assert "assumption: nothing shown calls run_report" in user
    assert 'lines="12-13"' in user  # only the function on the path is shown, not its neighbours


def ruling(reply: dict[str, Any], objections: list[Objection]) -> dict[str, Any]:
    by_id, chain = one_chain()
    return RulingAgent(ScriptedModel([json.dumps(reply)])).run(by_id, chain, objections)


OBJ = Objection(hop=1, file="store.py", line=13, quote="x", reason="a check", kind="validation", verified=True)


def test_ruling_follows_from_the_answers_not_from_an_overall_impression() -> None:
    base = {"broken_hop": 0, "missed_protection": None, "confidence": 0.9}
    out = ruling({**base, "rulings": [{"n": 1, "effect": "does_not_block", "why": "w"}], "verdict": "exploitable"}, [OBJ])
    assert out["works"] and out["objections"][0].ruling == "bypassed"
    out = ruling({**base, "rulings": [{"n": 1, "effect": "blocks_attack", "why": "w"}], "verdict": "exploitable"}, [OBJ])
    assert not out["works"]  # an objection left standing outweighs the word "exploitable"
    out = ruling({**base, "rulings": [], "verdict": "exploitable"}, [OBJ])
    assert not out["works"] and out["objections"][0].why == "not ruled on"  # silence does not dismiss the defence
    out = ruling({**base, "rulings": [], "verdict": "exploitable", "broken_hop": 1}, [])
    assert not out["works"] and out["broken_hop"] == 1
    out = ruling({**base, "rulings": [], "verdict": "protected"}, [])
    assert not out["works"]


def test_a_protection_the_judge_adds_needs_a_kind() -> None:
    base = {"rulings": [], "broken_hop": 0, "verdict": "exploitable", "confidence": 0.9}
    out = ruling({**base, "missed_protection": {"line": 13, "quote": "x = 1", "why": "No check exists."}}, [])
    assert out["works"] and out["objections"] == []
    out = ruling({**base, "missed_protection": {"line": 13, "quote": "x = 1", "kind": "allow-list", "why": "fixed names"}}, [])
    assert not out["works"] and out["objections"][0].why == "found by the judge"


def test_ruling_prompt_uses_answers_that_cannot_be_read_backwards() -> None:
    for word in ("blocks_attack", "does_not_block", "exploitable", "protected", "unsure"):
        assert f'"{word}"' in RulingAgent.SYSTEM
    assert "exploit code" in RulingAgent.SYSTEM


# ---------------------------------------------------------------- the whole engine


def test_facts_from_two_files_are_chained_into_findings() -> None:
    out, script = scan()
    result = out.result
    by_spot = {(f.file, f.line): f for f in result.findings}
    # routes.py report -> store.py run_report: reported at the dangerous line, flow span at the entry
    hit = by_spot[("store.py", line("store.py", "report --name"))]
    assert hit.flow_file == "routes.py" and hit.flow_line == line("routes.py", 'name = request.args["name"]')
    assert hit.cwe == "CWE-78" and hit.severity == "critical"
    assert sum(step.startswith("hop") for step in hit.trace) == 2
    # the second-order path: form field -> notes table -> latest_note -> digest's shell command
    stored = by_spot[("store.py", line("store.py", "mail -s"))]
    assert stored.flow_file == "routes.py" and sum(step.startswith("hop") for step in stored.trace) == 4
    assert result.stats["facts"] == 7 and result.stats["verified_facts"] == 7
    assert result.stats["confirmed"] == 2 and result.stats["refuted"] == 1 and result.errors == []
    assert script.calls.count("facts") == 2


def test_a_chain_with_a_standing_objection_is_not_reported_and_stays_in_the_graph() -> None:
    out, _ = scan()
    assert all(f.flow_line != line("routes.py", "def report_checked") + 1 for f in out.result.findings)
    kinds = {(n["kind"], n["status"]) for n in out.graph["nodes"]}
    assert {("ground", "verified"), ("conclusion", "verified"), ("conclusion", "refuted"), ("defence", "holds"), ("outcome", "confirmed")} <= kinds
    ids = {n["id"] for n in out.graph["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids for e in out.graph["edges"])


def test_a_fact_whose_quote_is_not_in_the_file_is_never_linked() -> None:
    def model(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM) and 'file="store.py"' in user:
            data = facts_for("store.py")
            data["functions"][2]["flows"][0]["to"]["quote"] = "os.system(name)  # not in the file"
            return json.dumps(data)
        return Script()(system, user)

    out = GraphSwarm(ScriptedModel(model), files=FILES).scan(units())
    assert out.result.stats["facts"] == 7 and out.result.stats["verified_facts"] == 6
    assert all(f.line != line("store.py", "report --name") for f in out.result.findings)
    assert ("ground", "assumed") in {(n["kind"], n["status"]) for n in out.graph["nodes"]}


def test_a_verdict_its_own_rulings_contradict_is_uncertain() -> None:
    # hop 1 is wrong on purpose: the quoted line is in the other file of the chain, and is still found
    out, _ = scan(objections=[{"hop": 1, "line": line("store.py", "import subprocess"), "quote": "import subprocess",
                               "kind": "safe-api", "reason": "The call is safe."}],
                  rulings=[{"n": 1, "effect": "blocks_attack", "why": "w"}], verdict="exploitable")
    assert out.result.findings == [] and out.result.stats["uncertain"] == 2 and out.result.stats["refuted"] == 1


def test_objections_quoting_lines_that_do_not_exist_are_ignored() -> None:
    out, _ = scan(objections=[{"hop": 1, "line": 3, "quote": "sanitise(everything)", "kind": "validation", "reason": "All input is cleaned."}],
                  rulings=[{"n": 1, "effect": "blocks_attack", "why": "w"}])
    assert len(out.result.findings) == 2  # the invented check never reached the judge


def test_a_unit_whose_facts_cannot_be_read_is_cut_in_two() -> None:
    out, script = scan(facts_fail="store.py")
    assert out.result.errors == []
    assert script.calls.count("facts") > 2  # the failed unit was read again in halves


def test_halves_cut_at_a_definition_and_keep_line_numbers() -> None:
    unit = next(u for u in units() if u.file == "store.py")
    first, second = _halves(unit)[:2]
    assert first.start_line == unit.start_line and second.start_line == first.end_line + 1 or second.start_line > first.end_line
    assert second.text.splitlines()[0] == FILES["store.py"].splitlines()[second.start_line - 1]
    assert _halves(Unit(file="a.py", language="python", start_line=1, end_line=2, text="a\nb")) == []


def test_a_dead_end_at_a_library_call_is_read_again_with_a_hint() -> None:
    hints: list[str] = []

    def model(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM):
            if "stopped short" in user:
                hints.append(user)
                return json.dumps({"functions": [{"name": "report", "params": ["request"], "flows": [
                    {"from": point("routes.py", "external", "the name query parameter", 'name = request.args["name"]'),
                     "to": point("routes.py", "call", "run_report", "return run_report(name)", 0)}]}]})
            if 'file="routes.py"' in user:
                return json.dumps({"functions": [{"name": "report", "params": ["request"], "flows": [
                    {"from": point("routes.py", "external", "the name query parameter", 'name = request.args["name"]'),
                     "to": point("routes.py", "call", "name.strip", "return run_report(name)", 0)}]}]})
            return json.dumps(facts_for("store.py"))
        return Script()(system, user)

    out = GraphSwarm(ScriptedModel(model), files=FILES).scan(units())
    assert len(hints) == 1 and "name.strip is a library call" in hints[0]
    assert out.result.stats["repaired_units"] == 1
    assert any(f.flow_file == "routes.py" for f in out.result.findings)


def test_one_failing_chain_does_not_stop_the_scan() -> None:
    def model(system: str, user: str) -> str:
        if system.startswith(DefenderAgent.SYSTEM) and "mail -s" in user:
            raise LLMError("server down")
        return Script()(system, user)

    out = GraphSwarm(ScriptedModel(model), files=FILES).scan(units())
    assert len(out.result.findings) == 1 and len(out.result.errors) == 1 and "server down" in out.result.errors[0]


def test_bad_concurrency_is_refused() -> None:
    with pytest.raises(ValueError):
        GraphSwarm(ScriptedModel([]), files={}, concurrency=0)


# ---------------------------------------------------------------- local variables mistaken for stores


def test_a_store_nothing_writes_becomes_the_result_of_the_call_on_that_line() -> None:
    from araxy.graph import settle_starts

    take = flow("t", "w.py", "process", Point("store", "job", 3, "job = queue.claim_next(conn)"), Point("call", "export", 4, "export(job)", arg=0))
    real = flow("r", "w.py", "load", Point("store", "jobs", 8, "row = db.get()"), Point("return", "", 9, "return row"))
    write = flow("w", "q.py", "enqueue", Point("param", "name", 1, "def enqueue(name):"), Point("store", "the jobs table", 2, "insert"), ("name",))
    own = flow("o", "w.py", "process", Point("store", "state", 5, "state = process(x)"), Point("return", "", 6, "return state"))
    settled = {f.id: f for f in settle_starts([take, real, write, own], named={"claim_next", "export", "process", "enqueue"})}
    assert (settled["t"].start.kind, settled["t"].start.name) == ("result", "claim_next")
    assert settled["r"].start.kind == "store"  # a store some flow writes is left alone
    assert settled["o"].start.kind == "store"  # a call to the function itself explains nothing


def test_stored_input_is_followed_through_a_misnamed_local_variable() -> None:
    def model(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM) and 'file="store.py"' in user:
            data = facts_for("store.py")
            digest = data["functions"][3]["flows"][0]
            digest["from"] = {"kind": "store", "name": "body", "line": digest["from"]["line"], "quote": digest["from"]["quote"]}
            return json.dumps(data)
        return Script()(system, user)

    out = GraphSwarm(ScriptedModel(model), files=FILES).scan(units())
    assert any(f.line == line("store.py", "mail -s") and f.flow_file == "routes.py" for f in out.result.findings)


# ---------------------------------------------------------------- drawing the graph


def test_mermaid_draws_confirmed_chains_and_neutralises_markup() -> None:
    from araxy.graph import to_mermaid

    out, _ = scan()
    out.graph["nodes"][0]["text"] += ' "]; click n0 call evil() <script>'
    text = to_mermaid(out.graph)
    assert text.startswith("flowchart BT\n") and "classDef outcome" in text and "-->" in text
    assert "<script>" not in text and "click n0 call evil()" not in text and '"];' not in text.replace('"]\n', "")
    drawn = sum(1 for row in text.splitlines() if row.startswith("  n") and '["' in row)
    assert drawn < len(out.graph["nodes"])  # the refuted chain and unused facts are left out
    assert len(to_mermaid(out.graph, confirmed_only=False).splitlines()) > len(text.splitlines())
    assert to_mermaid({}) == "flowchart BT\n"
