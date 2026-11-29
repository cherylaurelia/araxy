"""Failing tests for the CLI and output defects found in the 2026-11-28 hunt (L1 to L9).

Each test drives a public entry point (cli.main, to_sarif, render_markdown, bench/score.py run as
a subprocess) and fails today for the defect's own reason.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest

from araxy import cli
from araxy.agents.hypothesis import HypothesisAgent
from araxy.agents.reporter import ReporterAgent
from araxy.agents.skeptic import SkepticAgent
from araxy.agents.surface import SurfaceAgent
from araxy.agents.tracer import TracerAgent
from araxy.llm import Completion, LLMError, ScriptedModel
from araxy.llm_openai import OpenAICompatModel
from araxy.report_md import render_markdown
from araxy.review import CheckerAgent, SpotterAgent
from araxy.types import Evidence, Finding, ScanResult

REPO_ROOT = Path(__file__).resolve().parents[2]
SCORE_PY = REPO_ROOT / "bench" / "score.py"

VULNERABLE = "import os\n\ndef run(cmd):\n    os.system(cmd)\n"
FLAW = (3, 4, [(3, "def run(cmd):"), (4, "os.system(cmd)")])  # entry line, sink line, quoted lines


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("ARAXY_API_KEY", "ARAXY_MODEL", "ARAXY_BASE_URL", "ARAXY_JUDGE_MODEL",
                 "ARAXY_JUDGE_EXTRA_BODY", "ARAXY_JUDGE_OUTPUT_HEADROOM", "ARAXY_EXTRA_BODY", "ARAXY_OUTPUT_HEADROOM"):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))


# --- helpers -----------------------------------------------------------------------------------


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=root, capture_output=True, text=True, timeout=30, check=True,
    )
    return proc.stdout.strip()


def specialist_reply(system: str, user: str, plans: dict[str, tuple[int, int, list[tuple[int, str]]]]) -> str:
    """Play the five line-engine specialists; `plans` maps a file to (entry line, sink line, quoted lines)."""
    match = re.search(r'<code file="([^"]+)" lines="(\d+)-(\d+)"', user)
    plan = plans.get(match.group(1)) if match else None
    if system.startswith(SurfaceAgent.SYSTEM.rstrip()):
        entries = [] if plan is None else [{"function": "run", "line": plan[0], "input": "the cmd argument", "reason": "public"}]
        return json.dumps({"entry_points": entries})
    if system.startswith(TracerAgent.SYSTEM.rstrip()):
        assert plan is not None
        return json.dumps({"flows": [{"sink": "os.system(cmd)", "sink_line": plan[1], "path": ["cmd reaches os.system"], "sanitizers": []}], "needs": []})
    if system.startswith(HypothesisAgent.SYSTEM.rstrip()):
        return json.dumps({"vulnerable": True, "cwe": "CWE-78", "title": "Command injection in run via cmd",
                           "attacker_input": "a hostile value", "impact": "Remote command execution.", "preconditions": []})
    if system.startswith(SkepticAgent.SYSTEM.rstrip()):
        assert plan is not None
        return json.dumps({"evidence": [{"line": n, "quote": q} for n, q in plan[2]], "reasoning": "The input reaches the call.",
                           "status": "confirmed", "confidence": 0.9})
    if system.startswith(ReporterAgent.SYSTEM.rstrip()):
        return json.dumps({"severity": "high", "description": "cmd reaches a shell.", "reproduction": "Send a hostile cmd.", "fix": "Use an argument list."})
    raise AssertionError(f"unknown system prompt: {system[:80]!r}")


def line_engine(plans: dict[str, tuple[int, int, list[tuple[int, str]]]]) -> ScriptedModel:
    return ScriptedModel(lambda system, user: specialist_reply(system, user, plans))


def run_cli(argv: list[str], capsys: pytest.CaptureFixture[str], model: Any = None) -> tuple[int, str, str]:
    code = cli.main(argv, model=model)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- L1 ----------------------------------------------------------------------------------------

_URI_REFERENCE = re.compile(r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*$")  # RFC 3986, no "?" or "#" in a path


def test_L1_sarif_uri_is_a_percent_encoded_reference_for_awkward_file_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """SARIF 2.1.0 3.4.3: artifactLocation.uri SHALL be an RFC 3986 URI reference (README: "a SARIF 2.1.0 log for GitHub code scanning")."""
    names = ["my app.py", "naïve.py", "c#sharp.py", "a%41.py"]
    root = tmp_path / "proj"
    for name in names:
        write(root, name, VULNERABLE)
    code, out, err = run_cli(["scan", str(root), "-q", "--format", "sarif"], capsys, line_engine({name: FLAW for name in names}))
    log = json.loads(out)
    results = log["runs"][0]["results"]
    assert len(results) == len(names), (code, err)
    uris = [
        loc["physicalLocation"]["artifactLocation"]["uri"]
        for result in results
        for loc in [*result["locations"], *result.get("relatedLocations", [])]
    ]
    problems = []
    for uri in uris:
        parts = urlsplit(uri)
        if not _URI_REFERENCE.match(uri):
            problems.append(f"{uri!r} is not a valid RFC 3986 URI reference")
        elif parts.fragment or parts.query or parts.scheme or parts.netloc:
            problems.append(f"{uri!r} parses as more than a path: {parts}")
    round_trip = {unicodedata.normalize("NFC", unquote(uri)) for uri in uris}
    if round_trip != {unicodedata.normalize("NFC", name) for name in names}:
        problems.append(f"uris decode to {sorted(round_trip)}, not {sorted(names)}")
    assert not problems, "\n".join(problems)


# --- L2 ----------------------------------------------------------------------------------------


def _judge_models(monkeypatch: pytest.MonkeyPatch, project: Path, argv_extra: list[str]) -> tuple[int, dict[str, set[str]]]:
    """Run `araxy scan` with models built from the environment; return the exit code and, per
    step, the names of the models that served it. Only the HTTP call is replaced."""
    served: dict[str, set[str]] = {}

    def complete(self: OpenAICompatModel, system: str, user: str, **kwargs: Any) -> Completion:
        step = "skeptic" if system.startswith(SkepticAgent.SYSTEM.rstrip()) else "other"
        served.setdefault(step, set()).add(self.name)
        return Completion(text=specialist_reply(system, user, {"app.py": FLAW}), prompt_tokens=1, completion_tokens=1)

    monkeypatch.setattr(OpenAICompatModel, "complete", complete)
    code = cli.main(["scan", str(project), "-q", "--format", "json", "--fail-on", "never", *argv_extra])
    return code, served


def test_L2_judge_uses_the_model_flag_when_no_judge_model_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """README options table: "`--model`, `--base-url` | Override `ARAXY_MODEL`, `ARAXY_BASE_URL`"; ARAXY_JUDGE_EXTRA_BODY lets "one model" judge with its own settings."""
    project = tmp_path / "proj"
    write(project, "app.py", VULNERABLE)
    monkeypatch.setenv("ARAXY_JUDGE_EXTRA_BODY", '{"reasoning": {"enabled": true}}')
    flags = ["--model", "flag-model", "--base-url", "http://127.0.0.1:9/v1"]

    code, served = _judge_models(monkeypatch, project, flags)  # no ARAXY_MODEL in the environment
    capsys.readouterr()
    assert code == 0, "the judge could not be built although --model and --base-url were given"
    assert served["skeptic"] == {"flag-model"}

    monkeypatch.setenv("ARAXY_MODEL", "env-model")  # now the environment names a different model
    code, served = _judge_models(monkeypatch, project, flags)
    capsys.readouterr()
    assert code == 0
    assert served["other"] == {"flag-model"}
    assert served["skeptic"] == {"flag-model"}, "the judge ignored --model and used ARAXY_MODEL"


# --- L3 ----------------------------------------------------------------------------------------


def test_L3_output_into_a_missing_directory_is_refused_before_any_model_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """README exit codes: "2 | Usage or configuration error (bad path, ...)"; a bad --output path must not cost a whole scan."""
    project = tmp_path / "proj"
    write(project, "app.py", VULNERABLE)
    report = tmp_path / "no_such_dir" / "report.md"
    model = line_engine({"app.py": FLAW})
    code, out, err = run_cli(["scan", str(project), "-q", "--output", str(report)], capsys, model)
    assert code == 2
    assert model.calls == [], f"{len(model.calls)} model calls were spent before the bad --output was noticed"
    assert "report.md" in err, f"the error does not name the path the user gave: {err!r}"


# --- L4 ----------------------------------------------------------------------------------------


def _headline_blocks(md: str) -> list[str]:
    return [block.strip() for block in md.split("\n\n")]


def test_L4_markdown_does_not_declare_a_clean_scan_when_it_was_incomplete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """README exit code 3: "The scan ran but hit errors or its budget"; a report with errors or a spent budget cannot headline "No vulnerabilities found."."""
    with_errors = render_markdown(ScanResult(errors=["a.py:1-2: connection refused"], stats={"units": 0}))
    assert "No vulnerabilities found." not in _headline_blocks(with_errors)
    out_of_budget = render_markdown(ScanResult(budget_exhausted=True, stats={"units": 0}))
    assert "No vulnerabilities found." not in _headline_blocks(out_of_budget)

    project = tmp_path / "proj"
    write(project, "a.py", "def f(x):\n    return x\n")

    def down(system: str, user: str) -> str:
        raise LLMError("connection refused")

    code, out, err = run_cli(["scan", str(project), "-q"], capsys, ScriptedModel(down))
    assert code == 3
    assert "No vulnerabilities found." not in _headline_blocks(out)


# --- L5 ----------------------------------------------------------------------------------------


def _three_files_one_changed(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    for name in ("a.py", "b.py", "c.py"):
        write(root, name, "def f(x):\n    return x\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    write(root, "a.py", "def f(x):\n    return x + 1\n")
    git(root, "commit", "-q", "-am", "head")
    return root


def test_L5_pr_dry_run_lists_and_counts_only_the_changed_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """README `--dry-run`: "List the files and units that would be reviewed"; only a.py has a unit that touches the change."""
    root = _three_files_one_changed(tmp_path)
    code, out, err = run_cli(["pr", str(root), "--base", "HEAD~1", "--dry-run", "--format", "json"], capsys)
    assert code == 0, err
    plan = json.loads(out)
    assert [unit["file"] for unit in plan["units"]] == ["a.py"]
    assert plan["files"] == ["a.py"]

    code, out, err = run_cli(["pr", str(root), "--base", "HEAD~1", "--dry-run"], capsys)
    assert code == 0, err
    assert "b.py" not in out and "c.py" not in out
    counts = [int(m.group(1)) for m in re.finditer(r"\b(\d+) files?\b", out)]
    assert counts and all(n == 1 for n in counts), f"the text plan counts files that will not be reviewed: {out!r}"


# --- L6 ----------------------------------------------------------------------------------------

_LIST_MARKER = re.compile(r"^ {0,3}(?:[-+*]|\d{1,9}[.)])(?:\s|$)")


def test_L6_markdown_evidence_file_label_cannot_start_a_list(tmp_path: Path) -> None:
    """report_md module docstring: model and repository text "is flattened so it cannot start new blocks"."""
    paths = ["- x.py", "1. x.py"]
    finding = Finding(
        id="ARX-001", title="Command injection", cwe="CWE-78", severity="high", confidence=0.9, file="app.py", line=1, end_line=1,
        description="d", impact="i", reproduction="r", fix="f",
        evidence=[Evidence(file=path, line=1, quote="os.system(cmd)") for path in paths],
    )
    md = render_markdown(ScanResult(findings=[finding]))
    in_fence, block_starts = False, []
    for line in md.split("\n"):
        if line.startswith("```"):
            in_fence = not in_fence
        elif not in_fence and _LIST_MARKER.match(line):
            block_starts.append(line)
    assert not block_starts, f"these lines render as list items: {block_starts}"


# --- L7, L8 ------------------------------------------------------------------------------------


def _bench_apps(tmp_path: Path, names: list[str], *, safe: int = 0) -> Path:
    """`names` apps, each with one flaw at app.py 1-5 and `safe` look-alikes at 10-14, 20-24, ..."""
    apps = tmp_path / "apps"
    for name in names:
        truth = {
            "vulnerabilities": [{"id": f"{name}-flaw", "file": "app.py", "start_line": 1, "end_line": 5, "cwe": "CWE-78"}],
            "safe": [{"file": "app.py", "start_line": 10 * (i + 1), "end_line": 10 * (i + 1) + 4, "function": f"ok_{i}"} for i in range(safe)],
        }
        (apps / name).mkdir(parents=True)
        (apps / name / "GROUND_TRUTH.json").write_text(json.dumps(truth))
    return apps


def _score(results: Path, apps: Path) -> str:
    proc = subprocess.run([sys.executable, "-I", str(SCORE_PY), str(results), str(apps)], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


FOUND_FLAW = {"file": "app.py", "line": 3, "end_line": 3, "flow_file": "app.py", "flow_line": 3, "cwe": "CWE-78"}


def test_L7_score_counts_an_app_without_a_report_as_missed(tmp_path: Path) -> None:
    """README Benchmark: "A case whose scan fails counts as unsolved"; recall is over every app that has a GROUND_TRUTH."""
    apps = _bench_apps(tmp_path, ["app-one", "app-two"])
    results = tmp_path / "results"
    results.mkdir()
    (results / "app-one.json").write_text(json.dumps({"findings": [FOUND_FLAW], "stats": {}, "errors": []}))  # app-two has no report
    total = next(line for line in _score(results, apps).splitlines() if line.startswith("TOTAL"))
    match = re.search(r"found\s+(\d+)\s*/\s*(\d+)", total)
    assert match, total
    assert (match.group(1), match.group(2)) == ("1", "2"), f"the app with no report vanished from the denominator: {total!r}"


def test_L8_score_counts_distinct_look_alikes_flagged(tmp_path: Path) -> None:
    """bench/README results table: "Look-alikes flagged | 1 / 80", a count of look-alike functions, not of findings."""
    apps = _bench_apps(tmp_path, ["app-one"], safe=2)
    results = tmp_path / "results"
    results.mkdir()
    on_one_look_alike = [{"file": "app.py", "line": 10 + i, "end_line": 10 + i, "cwe": "CWE-0"} for i in range(3)]  # all inside ok_0
    (results / "app-one.json").write_text(json.dumps({"findings": [FOUND_FLAW, *on_one_look_alike], "stats": {}, "errors": []}))
    total = next(line for line in _score(results, apps).splitlines() if line.startswith("TOTAL"))
    match = re.search(r"(\d+)\s+(?:of|/)\s+(\d+)\s+look-alikes?\s+flagged", total)
    assert match, total
    assert (match.group(1), match.group(2)) == ("1", "2"), f"one look-alike was flagged three times: {total!r}"


# --- L9 ----------------------------------------------------------------------------------------


def test_L9_report_says_when_max_comments_dropped_confirmed_defects(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """README `--max-comments`: "report at most N defects"; two confirmed defects with N=1 must not look like one defect."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    write(root, "a.py", "x = 1\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    write(root, "a.py", "def f(a):\n    return a[0]\n\n\ndef g(b):\n    return b[1]\n")
    git(root, "commit", "-q", "-am", "head")

    def reviewers(system: str, user: str) -> str:
        if system.startswith(SpotterAgent.SYSTEM.rstrip()):
            return json.dumps({"defects": [{"line": 2, "kind": "crash", "claim": "a may be empty", "reason": "r"},
                                           {"line": 6, "kind": "crash", "claim": "b may be short", "reason": "r"}], "needs": []})
        assert system.startswith(CheckerAgent.SYSTEM.rstrip())
        first = "a may be empty" in user
        return json.dumps({"evidence": [{"line": 2 if first else 6, "quote": "return a[0]" if first else "return b[1]"}], "reasoning": "r",
                           "status": "confirmed", "confidence": 0.9, "title": "index error", "comment": "c", "severity": "high", "fix": "f"})

    argv = ["pr", str(root), "--base", "HEAD~1", "--review", "bugs", "--max-comments", "1", "-q", "--fail-on", "never"]
    code, out, err = run_cli([*argv, "--format", "json"], capsys, ScriptedModel(reviewers))
    report = json.loads(out)
    assert len(report["findings"]) == 1 and report["stats"]["review_confirmed"] == 2, (code, err)
    in_json = any("dropped_by_limit" in key and value == 1 for key, value in report["stats"].items())

    code, out, err = run_cli(argv, capsys, ScriptedModel(reviewers))
    in_markdown = re.search(r"(?i)dropped|omitted|not shown|left out|cut off|max-comments", out) is not None
    assert in_json or in_markdown, "one confirmed defect was cut by --max-comments and neither the JSON stats nor the report says so"
