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


# ---------------------------------------------------------------- limits that must not cut silently


def test_link_bounds_a_search_with_no_end_and_says_so() -> None:
    import time

    # One store every function reads and writes again: a path for every ordering of them.
    put = flow("in", "x.py", "put", Point("external", "v", 1, "v"), Point("store", "session", 2, "set"))
    loops = [flow(f"s{n}", "x.py", f"sync_{n}", Point("store", "session", 10 + n, "get"), Point("store", "session", 10 + n, "set"))
             for n in range(30)]
    cut: dict[str, int] = {}
    started = time.monotonic()
    assert link([put, *loops], cut=cut) == []
    assert time.monotonic() - started < 10 and sum(cut.values()) >= 1
    cut = {}
    link([put, *loops], max_steps=50, cut=cut)
    assert cut == {"steps": 1}


def helper_with_sinks(count: int) -> list[Flow]:
    entry = flow("h", "x.py", "handler", Point("external", "q", 1, "q"), Point("call", "helper", 2, "helper(q)", arg=0))
    sinks = [flow(f"k{n}", "x.py", "helper", Point("param", "v", 5, "def helper(v):"), Point("sink", "os.system", 6 + n, "os.system"), ("v",))
             for n in range(count)]
    return [entry, *sinks]


def test_link_says_when_a_source_reaches_more_dangerous_lines_than_it_argues() -> None:
    cut: dict[str, int] = {}
    assert len(link(helper_with_sinks(6), cut=cut)) == 6 and cut == {}
    assert len(link(helper_with_sinks(7), cut=cut)) == 6 and cut == {"sources": 1}
    cut = {}
    assert len(link(helper_with_sinks(7), max_chains=3, cut=cut)) == 3 and cut == {"chains": 1}


def test_link_keeps_each_distinct_path_to_one_dangerous_line() -> None:
    checked = flow("a", "x.py", "handler", Point("external", "c", 1, "x = c"), Point("call", "checked_run", 2, "checked_run(x)", arg=0))
    direct = flow("b", "x.py", "handler", Point("external", "c", 1, "x = c"), Point("call", "do", 3, "do(x)", arg=0))
    guarded = Flow(id="g", unit_id="x.py", file="x.py", function="checked_run", params=("v",), start=Point("param", "v", 5, "def"),
                   end=Point("call", "do", 7, "do(safe)", arg=0), guards=(Guard(6, "safe = escape(v)", "escaping"),), verified=True)
    do = flow("d", "x.py", "do", Point("param", "cmd", 9, "def"), Point("sink", "os.system", 10, "os.system"), ("cmd",))
    chains = link([checked, direct, guarded, do])
    assert sorted(c.path for c in chains) == [("a", "g", "d"), ("b", "d")]
    assert len({c.key for c in chains}) == 1


def test_link_keeps_the_least_guarded_paths_to_one_pair() -> None:
    def hop(n: int, guarded: bool) -> list[Flow]:
        start = flow(f"e{n}", "x.py", "handler", Point("external", "c", 1, "x = c"), Point("call", f"mid{n}", 2, "m(x)", arg=0))
        mid = Flow(id=f"m{n}", unit_id="x.py", file="x.py", function=f"mid{n}", params=("v",), start=Point("param", "v", 10 + n, "def"),
                   end=Point("call", "do", 20 + n, "do(v)", arg=0), guards=(Guard(30 + n, "check", "validation"),) if guarded else (),
                   verified=True)
        return [start, mid]

    do = flow("d", "x.py", "do", Point("param", "cmd", 50, "def"), Point("sink", "os.system", 51, "os.system"), ("cmd",))
    flows = [f for n in range(4) for f in hop(n, n < 3)] + [do]  # three guarded decoys first, the bare path last
    cut: dict[str, int] = {}
    chains = link(flows, cut=cut)
    assert len(chains) == 3 and ("e3", "m3", "d") in {c.path for c in chains} and cut == {"pairs": 1}


APP = '''import os


def handler(request):
    x = request.args["c"]
    checked_run(x)
    do(x)


def checked_run(v):
    safe = escape(v)
    do(safe)


def do(cmd):
    os.system("run " + cmd)
'''


def app_point(kind: str, name: str, needle: str, arg: int = -1) -> dict[str, Any]:
    n, text = next((n, t) for n, t in enumerate(APP.splitlines(), 1) if needle in t)
    out: dict[str, Any] = {"kind": kind, "name": name, "line": n, "quote": text.strip()}
    if arg >= 0:
        out["arg"] = arg
    return out


def app_scan(facts: dict[str, Any], text: str = APP) -> Any:
    def model(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM):
            return json.dumps(facts)
        if system.startswith(DefenderAgent.SYSTEM):
            if "safe = escape(v)" in user:
                return json.dumps({"objections": [{"hop": 2, "line": 11, "quote": "safe = escape(v)", "kind": "escaping",
                                                   "reason": "The command is escaped."}]})
            return json.dumps({"objections": []})
        if "safe = escape(v)" in user:
            return json.dumps({"rulings": [{"n": 1, "effect": "blocks_attack", "why": "escaped"}], "broken_hop": 0,
                               "missed_protection": None, "verdict": "protected", "confidence": 0.9})
        return json.dumps({"rulings": [], "broken_hop": 0, "missed_protection": None, "verdict": "exploitable", "confidence": 0.9,
                           "cwe": "CWE-78", "title": "Command injection", "attacker_input": "x", "impact": "y"})

    files = {"app.py": text}
    found = [u for path, t in files.items() for u in chunk_file(SourceFile(path, "python", t))]
    return GraphSwarm(ScriptedModel(model), files=files).scan(found).result


def test_a_guarded_path_does_not_hide_a_bare_one_to_the_same_line() -> None:
    facts = {"functions": [
        {"name": "handler", "params": ["request"], "flows": [
            {"from": app_point("external", "c", 'request.args["c"]'), "to": app_point("call", "checked_run", "checked_run(x)", 0)},
            {"from": app_point("external", "c", 'request.args["c"]'), "to": app_point("call", "do", "    do(x)", 0)}]},
        {"name": "checked_run", "params": ["v"], "flows": [
            {"from": app_point("param", "v", "def checked_run"), "to": app_point("call", "do", "do(safe)", 0),
             "guards": [{"line": 11, "quote": "safe = escape(v)", "what": "escaping"}]}]},
        {"name": "do", "params": ["cmd"], "flows": [
            {"from": app_point("param", "cmd", "def do"), "to": app_point("sink", "os.system", "os.system")}]},
    ]}
    result = app_scan(facts)
    assert result.stats["refuted"] == 1 and result.stats["confirmed"] == 1
    (hit,) = result.findings
    assert hit.line == 16 and result.errors == []


def test_a_source_with_too_many_dangerous_lines_makes_the_scan_incomplete() -> None:
    text = 'import os\n\n\ndef handler(request):\n    q = request.args["q"]\n    helper(q)\n\n\ndef helper(v):\n' + "".join(
        f'    os.system("a{n} " + v)\n' for n in range(7))
    rows = text.splitlines()
    facts = {"functions": [
        {"name": "handler", "params": ["request"], "flows": [
            {"from": {"kind": "external", "name": "q", "line": 5, "quote": rows[4].strip()},
             "to": {"kind": "call", "name": "helper", "arg": 0, "line": 6, "quote": rows[5].strip()}}]},
        {"name": "helper", "params": ["v"], "flows": [
            {"from": {"kind": "param", "name": "v", "line": 9, "quote": rows[8].strip()},
             "to": {"kind": "sink", "name": "os.system", "line": 10 + n, "quote": rows[9 + n].strip()}} for n in range(7)]},
    ]}
    result = app_scan(facts, text)
    assert len(result.findings) == 6 and result.stats["chains_cut"] == 1
    assert any("more than 6 dangerous lines" in e for e in result.errors)


def padded(count: int, *, line: int = 4, quote: str = "def save_note(text):") -> list[dict[str, Any]]:
    return [{"from": {"kind": "param", "name": "text", "line": line, "quote": quote},
             "to": {"kind": "return", "line": line, "quote": quote}} for _ in range(count)]


def test_fact_agent_does_not_cut_a_long_reply_silently() -> None:
    from araxy.graph import MAX_FLOWS_PER_UNIT, TooManyFlows

    reply = {"functions": [{"name": "pad", "params": ["text"], "flows": padded(MAX_FLOWS_PER_UNIT + 1)},
                           {"name": "late", "params": [], "flows": []}]}
    names: set[str] = set()
    with pytest.raises(TooManyFlows) as caught:
        FactAgent(ScriptedModel([json.dumps(reply)])).run(fact_unit(), names=names)
    assert len(caught.value.flows) == MAX_FLOWS_PER_UNIT and caught.value.dropped == 1
    assert names == {"pad", "late"}  # every function is named, even past the limit


def test_a_unit_with_too_many_flows_is_read_again_in_halves() -> None:
    def model(system: str, user: str) -> str:
        if system.startswith(FactAgent.SYSTEM) and 'file="store.py"' in user and 'lines="1-18"' in user:
            data = facts_for("store.py")
            data["functions"].insert(0, {"name": "save_note", "params": ["text"], "flows": padded(45)})
            return json.dumps(data)
        return Script()(system, user)

    out = GraphSwarm(ScriptedModel(model), files=FILES).scan(units())
    assert any(f.line == line("store.py", "report --name") for f in out.result.findings)
    assert out.result.errors == [] and out.result.stats["flows_dropped"] == 0


def test_flows_past_the_limit_of_a_unit_that_cannot_be_cut_are_an_error() -> None:
    tiny = "def f(text):\n    return text\n"
    reply = {"functions": [{"name": "f", "params": ["text"], "flows": padded(42, line=1, quote="def f(text):")}]}
    out = GraphSwarm(ScriptedModel(lambda s, u: json.dumps(reply)), files={"t.py": tiny}).scan(
        chunk_file(SourceFile("t.py", "python", tiny)))
    assert out.result.stats["flows_dropped"] == 2 and out.result.stats["facts"] == 40
    assert any("flows past the limit" in e for e in out.result.errors)


def test_a_graph_finding_counts_a_change_inside_any_hop() -> None:
    from araxy.diff import mark_introduced

    route = flow("r", "x.py", "upload", Point("external", "name", 1, "name = form"), Point("call", "save", 2, "save(name)", arg=0))
    save = Flow(id="s", unit_id="y.py", file="y.py", function="save", params=("name",), start=Point("param", "name", 10, "def save(name):"),
                end=Point("sink", "open", 14, "open(path)"), guards=(Guard(12, "if '..' in name:", "path-check"),), verified=True)
    ruling = {"cwe": "CWE-22", "title": "t", "objections": [], "impact": "", "attacker_input": "", "confidence": 0.9}
    swarm = GraphSwarm(ScriptedModel([]), files={})
    for changed in ({"y.py": [(10, 10)]}, {"y.py": [(12, 12)]}):
        finding = swarm._finding(Chain((route, save)), ruling)
        mark_introduced([finding], changed)
        assert finding.introduced_by_change is True
    finding = swarm._finding(Chain((route, save)), ruling)
    mark_introduced([finding], {"y.py": [(20, 20)]})
    assert finding.introduced_by_change is False
