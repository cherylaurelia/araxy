"""End-to-end: the real pipeline (repo, chunker, symbols, all five agents, evidence, dedupe,
reports, cli) over tests/fixtures/vulnapp, with one scripted model playing every specialist.

Nothing in Araxy is monkeypatched. The scripted model answers from GROUND_TRUTH.json and the
real file text, so its quotes are genuine, except for one invented flaw that must be dropped.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from araxy import cli
from araxy.agents.hypothesis import HypothesisAgent
from araxy.agents.reporter import ReporterAgent
from araxy.agents.skeptic import SkepticAgent
from araxy.agents.surface import SurfaceAgent
from araxy.agents.tracer import TracerAgent
from araxy.llm import ScriptedModel

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"
TRUTH = json.loads((FIXTURE / "GROUND_TRUTH.json").read_text())
VULNS: list[dict[str, Any]] = TRUTH["vulnerabilities"]
SAFE: list[dict[str, Any]] = TRUTH["safe"]
# A flaw the "model" invents: the quote it cites does not exist anywhere in the fixture.
INVENTED: dict[str, Any] = {
    "file": "app.py",
    "function": "health",
    "start_line": 46,
    "end_line": 49,
    "cwe": "CWE-94",
    "title": "Code injection in health via remote_addr",
    "input": "the client address",
    "source": 'log.info("health check from %s", request.remote_addr)',
    "sink": 'log.info("health check from %s", request.remote_addr)',
    "fake_quote": 'return eval(request.args["expr"])',
}
SPECS = {s["function"]: s for s in [*VULNS, *SAFE, INVENTED]}


def file_lines(path: str) -> list[str]:
    return (FIXTURE / path).read_text().splitlines()


def line_of(path: str, quote: str, lo: int = 1, hi: int | None = None) -> int:
    """The 1-based line in lo..hi of `path` whose stripped text is `quote`."""
    lines = file_lines(path)
    hi = hi or len(lines)
    for n in range(lo, hi + 1):
        if lines[n - 1].strip() == quote:
            return n
    raise AssertionError(f"{quote!r} is not in {path}:{lo}-{hi}; the fixture and GROUND_TRUTH.json disagree")


def source_line(spec: dict[str, Any]) -> int:
    return line_of(spec["file"], spec["source"], spec["start_line"], spec["end_line"])


def sink_line(spec: dict[str, Any]) -> int:
    if "sink_file" in spec:
        return line_of(spec["sink_file"], spec["sink"])
    return line_of(spec["file"], spec["sink"], spec["start_line"], spec["end_line"])


# --- the scripted specialists ------------------------------------------------------------------


def _surface(user: str) -> dict[str, Any]:
    match = re.search(r'<code file="([^"]+)" lines="(\d+)-(\d+)"', user)
    assert match, "surface prompt has no fenced unit"
    path, lo, hi = match.group(1), int(match.group(2)), int(match.group(3))
    entries = [
        {"function": s["function"], "line": source_line(s), "input": s["input"], "reason": "a public HTTP route"}
        for s in SPECS.values()
        if s["file"] == path and lo <= source_line(s) <= hi
    ]
    # A hostile reply: a line outside the unit, which the surface agent must drop.
    entries.append({"function": "ghost", "line": hi + 500, "input": "nothing", "reason": "invented"})
    return {"entry_points": entries}


def _function(pattern: str, user: str) -> dict[str, Any]:
    match = re.search(pattern, user)
    assert match, f"no function found with {pattern!r}"
    return SPECS[match.group(1)]


def _tracer(user: str) -> dict[str, Any]:
    spec = _function(r"attacker-controlled input: .* in (\w+) \(line \d+\)", user)
    if "via" in spec and f'<context symbol="{spec["via"]}"' not in user:
        return {"flows": [], "needs": [spec["via"]]}
    flow = {
        "sink": spec["sink"],
        "sink_line": sink_line(spec),
        "path": [f"{spec['input']} flows to the sink"],
        "sanitizers": [],
    }
    return {"flows": [flow], "needs": []}


def _hypothesis(user: str) -> dict[str, Any]:
    spec = _function(r"attacker-controlled input: .* in (\w+) \(line \d+\)", user)
    cwe = spec.get("cwe") or spec["looks_like"]
    title = spec.get("title") or f"Possible {cwe} in {spec['function']}"
    return {
        "vulnerable": True,
        "cwe": cwe,
        "title": title,
        "attacker_input": f"a hostile value in {spec['input']}",
        "impact": "The attacker gains control of the operation.",
        "preconditions": [],
    }


def _skeptic(user: str) -> dict[str, Any]:
    spec = _function(r"entry: line \d+, in (\w+):", user)
    if spec is INVENTED:
        evidence = [{"line": 48, "quote": spec["fake_quote"]}]
        return {"status": "confirmed", "reasoning": "eval runs the input.", "confidence": 0.95, "evidence": evidence}
    if "blocker" in spec:
        blocker = line_of(spec["file"], spec["blocker"], spec["start_line"], spec["end_line"])
        evidence = [{"line": blocker, "quote": spec["blocker"]}]
        return {"status": "refuted", "reasoning": "A check blocks the attack.", "confidence": 0.9, "evidence": evidence}
    evidence = [{"line": source_line(spec), "quote": spec["source"]}, {"line": sink_line(spec), "quote": spec["sink"]}]
    if "via" in spec:
        evidence.append({"line": line_of(spec["sink_file"], spec["via_quote"]), "quote": spec["via_quote"]})
    return {"status": "confirmed", "reasoning": "The input reaches the sink unchecked.", "confidence": 0.9,
            "evidence": evidence}


def _reporter(user: str) -> dict[str, Any]:
    match = re.search(r"^title: (.*)$", user, re.MULTILINE)
    assert match
    spec = next(s for s in SPECS.values() if s.get("title") == match.group(1))
    return {
        "severity": spec["severity"],
        "description": f"{spec['input']} reaches a dangerous operation in {spec['function']}.",
        "reproduction": f"Send {spec['input']} with hostile content.",
        "fix": f"Validate or encode the input in {spec['function']}.",
    }


ROUTES = [
    (SurfaceAgent.SYSTEM, _surface),
    (TracerAgent.SYSTEM, _tracer),
    (HypothesisAgent.SYSTEM, _hypothesis),
    (SkepticAgent.SYSTEM, _skeptic),
    (ReporterAgent.SYSTEM, _reporter),
]


def specialists(system: str, user: str) -> str:
    """Play whichever specialist the system prompt belongs to."""
    for prompt, answer in ROUTES:
        if system.startswith(prompt.rstrip()):
            return json.dumps(answer(user))
    raise AssertionError(f"unknown system prompt: {system[:80]!r}")


# --- helpers -----------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("ARAXY_API_KEY", "ARAXY_MODEL", "ARAXY_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))


def run(argv: Sequence[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, ScriptedModel]:
    model = ScriptedModel(specialists)
    code = cli.main(list(argv), model=model)
    return code, capsys.readouterr().out, model


def overlaps(finding: dict[str, Any], spec: dict[str, Any]) -> bool:
    return (finding["file"] == spec["file"]
            and finding["line"] <= spec["end_line"] and spec["start_line"] <= finding["end_line"])


def scan_json(capsys: pytest.CaptureFixture[str], *extra: str) -> tuple[int, dict[str, Any], ScriptedModel]:
    code, out, model = run(["scan", str(FIXTURE), "-q", "--format", "json", "--concurrency", "4", *extra], capsys)
    return code, json.loads(out), model


# --- the fixture itself ------------------------------------------------------------------------


def test_ground_truth_matches_the_fixture_files() -> None:
    for spec in [*VULNS, *SAFE]:
        assert spec["start_line"] <= source_line(spec) <= spec["end_line"]
        assert file_lines(spec["file"])[spec["start_line"] - 1].startswith(f"def {spec['function']}(")
        sink_line(spec)
    assert not any(INVENTED["fake_quote"] in (FIXTURE / p).read_text() for p in ("app.py", "profiles.py", "codec.py"))


# --- scan mode ---------------------------------------------------------------------------------


def test_scan_reports_every_ground_truth_flaw_at_the_right_place(capsys: pytest.CaptureFixture[str]) -> None:
    code, data, _ = scan_json(capsys)
    findings = data["findings"]
    assert data["errors"] == [] and data["budget_exhausted"] is False
    assert len(findings) == len(VULNS)
    for spec in VULNS:
        (hit,) = [f for f in findings if overlaps(f, spec)]
        assert hit["cwe"] == spec["cwe"]
        assert hit["severity"] == spec["severity"]
        assert spec["start_line"] <= hit["line"] <= hit["end_line"] <= spec["end_line"]
        assert hit["line"] == source_line(spec)
    assert [f["id"] for f in findings] == [f"ARX-{n:03d}" for n in range(1, len(VULNS) + 1)]
    assert [f["severity"] for f in findings] == sorted((f["severity"] for f in findings),
                                                       key=["critical", "high", "medium", "low", "info"].index)
    assert code == 1  # critical and high findings, default --fail-on high


def test_scan_evidence_is_genuine_source_text(capsys: pytest.CaptureFixture[str]) -> None:
    _, data, _ = scan_json(capsys)
    for finding in data["findings"]:
        assert finding["evidence"]
        for ev in finding["evidence"]:
            assert file_lines(ev["file"])[ev["line"] - 1].strip() == ev["quote"]


def test_scan_follows_a_call_into_another_file(capsys: pytest.CaptureFixture[str]) -> None:
    _, data, model = scan_json(capsys)
    spec = next(s for s in VULNS if "via" in s)
    (hit,) = [f for f in data["findings"] if f["cwe"] == spec["cwe"]]
    where = {(e["file"], e["line"]) for e in hit["evidence"]}
    # The quote from codec.py sits on a line number the profiles.py unit also has; it must
    # still be attributed to, and verified against, codec.py.
    assert (spec["sink_file"], sink_line(spec)) in where
    assert (spec["sink_file"], line_of(spec["sink_file"], spec["via_quote"])) in where
    assert any(f'<context symbol="{spec["via"]}" file="{spec["sink_file"]}"' in user for _, user in model.calls)


def test_scan_drops_the_invented_flaw_and_the_refuted_look_alikes(capsys: pytest.CaptureFixture[str]) -> None:
    _, data, _ = scan_json(capsys)
    findings = data["findings"]
    assert not [f for f in findings if f["cwe"] == INVENTED["cwe"] or overlaps(f, INVENTED)]
    for spec in SAFE:
        assert not [f for f in findings if overlaps(f, spec)], spec["function"]
    stats = data["stats"]
    assert stats["hypotheses"] == len(VULNS) + len(SAFE) + 1
    assert stats["confirmed"] == len(VULNS)
    assert stats["refuted"] == len(SAFE)
    assert stats["uncertain"] == 1  # the invented flaw: "confirmed", but no quote survived
    assert stats["dropped_evidence"] >= 1
    assert stats["llm_calls"] > 0 and stats["errors"] == 0


def test_scan_sarif_is_well_formed(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["scan", str(FIXTURE), "-q", "--format", "sarif"], capsys)
    assert code == 1
    log = json.loads(out)
    assert log["version"] == "2.1.0" and "sarif" in log["$schema"]
    (sarif_run,) = log["runs"]
    driver = sarif_run["tool"]["driver"]
    assert driver["name"] == "Araxy"
    rule_ids = [r["id"] for r in driver["rules"]]
    assert sorted(rule_ids) == sorted({s["cwe"] for s in VULNS})
    results = sarif_run["results"]
    assert len(results) == len(VULNS)
    for result in results:
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]
        assert result["level"] == "error"
        (location,) = result["locations"]
        physical = location["physicalLocation"]
        assert physical["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert (FIXTURE / physical["artifactLocation"]["uri"]).is_file()
        region = physical["region"]
        assert 1 <= region["startLine"] <= region["endLine"]
        assert result["partialFingerprints"]["araxy/v1"]
        assert result["properties"]["security-severity"] in ("9.5", "8.0")
        assert result["relatedLocations"]
    fingerprints = [r["partialFingerprints"]["araxy/v1"] for r in results]
    assert len(set(fingerprints)) == len(fingerprints)


@pytest.mark.parametrize(("fail_on", "expected"), [("high", 1), ("critical", 1), ("medium", 1), ("never", 0)])
def test_scan_exit_code_follows_fail_on(capsys: pytest.CaptureFixture[str], fail_on: str, expected: int) -> None:
    code, _, _ = scan_json(capsys, "--fail-on", fail_on)
    assert code == expected


def test_scan_markdown_names_every_flaw(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["scan", str(FIXTURE), "-q"], capsys)
    assert code == 1
    for spec in VULNS:
        assert spec["cwe"] in out
    assert INVENTED["title"] not in out


def test_scan_stops_cleanly_when_the_budget_runs_out(capsys: pytest.CaptureFixture[str]) -> None:
    code, data, model = scan_json(capsys, "--max-calls", "3", "--fail-on", "never")
    assert data["budget_exhausted"] is True
    assert len(model.calls) == 3
    assert code == 3


# --- pr mode -----------------------------------------------------------------------------------


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=root, capture_output=True, text=True, timeout=30, check=True,
    )


@pytest.fixture
def pr_repo(tmp_path: Path) -> Path:
    """A git repo whose last commit adds find_user (the SQL injection) to an app that lacked it."""
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root)
    spec = next(s for s in VULNS if s["function"] == "find_user")
    full = (root / "app.py").read_text().splitlines(keepends=True)
    # Drop the function and the two blank lines after it, as it was before the change.
    before = full[: spec["start_line"] - 1] + full[spec["end_line"] + 2 :]
    (root / "app.py").write_text("".join(before))
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    git(root, "tag", "base")
    (root / "app.py").write_text("".join(full))
    git(root, "commit", "-q", "-am", "add user lookup")
    return root


def test_pr_marks_only_the_flaw_the_change_introduced(pr_repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["pr", str(pr_repo), "--base", "base", "-q", "--format", "json"], capsys)
    data = json.loads(out)
    marks = {f["cwe"]: f["introduced_by_change"] for f in data["findings"]}
    assert marks["CWE-89"] is True
    assert all(v is False for cwe, v in marks.items() if cwe != "CWE-89")
    sql = next(f for f in data["findings"] if f["cwe"] == "CWE-89")
    spec = next(s for s in VULNS if s["cwe"] == "CWE-89")
    assert (sql["file"], sql["line"]) == (spec["file"], source_line(spec))
    # profiles.py and codec.py did not change, so they were not reviewed.
    assert "CWE-502" not in marks
    assert code == 1  # the introduced flaw is high, and --fail-on defaults to high


def test_pr_fail_on_counts_only_introduced_findings(pr_repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # ping's command injection is critical but older than the change, so it does not fail the PR.
    code, out, _ = run(["pr", str(pr_repo), "--base", "base", "-q", "--format", "json", "--fail-on", "critical"], capsys)
    assert any(f["severity"] == "critical" for f in json.loads(out)["findings"])
    assert code == 0
