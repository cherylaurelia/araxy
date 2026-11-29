"""Tests for the `araxy` command line. The swarm is replaced by a fake; no model is ever called."""
from __future__ import annotations

import copy
import json
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from araxy import cli
from araxy.llm import ChatModel, ScriptedModel
from araxy.llm_cache import CachedModel
from araxy.llm_openai import OpenAICompatModel
from araxy.types import Evidence, Finding, ScanResult, Unit
from conftest import FakeClaude

SECRET = "sk-test-SECRET-0123456789"

APP = '''import subprocess


def run(request):
    cmd = request.args["cmd"]
    return subprocess.run(cmd, shell=True)


def helper(x):
    return x + 1
'''

ADDED = '''

def lookup(db, request):
    name = request.args["name"]
    return db.execute("SELECT * FROM users WHERE name = '" + name + "'")
'''


def finding(severity: str = "high", *, file: str = "app.py", line: int = 6, title: str = "Command injection") -> Finding:
    return Finding(
        id="ARX-1",
        title=title,
        cwe="CWE-78",
        severity=severity,  # type: ignore[arg-type]
        confidence=0.9,
        file=file,
        line=line,
        end_line=line,
        description="User input reaches a shell.",
        impact="Remote command execution.",
        reproduction="Send a cmd parameter containing shell metacharacters.",
        fix="Pass an argument list and drop shell=True.",
        evidence=[Evidence(file=file, line=line, quote="return subprocess.run(cmd, shell=True)")],
    )


class FakeSwarm:
    """Stands in for araxy.swarm.Swarm: records what it was given and returns a prepared result."""

    result: ScanResult = ScanResult()
    events: Sequence[tuple[str, dict[str, Any]]] = ()
    instances: list["FakeSwarm"] = []

    def __init__(self, model: ChatModel, **kwargs: Any):
        self.model = model
        self.kwargs = kwargs
        self.units: list[Unit] = []
        type(self).instances.append(self)

    def scan(self, units: Sequence[Unit]) -> ScanResult:
        self.units = list(units)
        on_event = self.kwargs.get("on_event")
        for kind, data in self.events:
            assert on_event is not None
            on_event(kind, data)
        return copy.deepcopy(self.result)


@pytest.fixture
def swarm(monkeypatch: pytest.MonkeyPatch) -> type[FakeSwarm]:
    fake = type("Fake", (FakeSwarm,), {"result": ScanResult(stats={"units": 1}), "events": (), "instances": []})
    monkeypatch.setattr(cli, "Swarm", fake)
    return fake


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("ARAXY_API_KEY", "ARAXY_MODEL", "ARAXY_BASE_URL", "ARAXY_CACHE_DIR", "ARAXY_JUDGE_MODEL",
                 "ARAXY_CLAUDE_EFFORT", "ARAXY_JUDGE_CLAUDE_EFFORT"):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(APP)
    (root / "README.txt").write_text("not source\n")
    return root


def run(argv: Sequence[str], model: ChatModel | None = None) -> int:
    return cli.main(list(argv), model=model if model is not None else ScriptedModel([]))


def git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return proc.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A git repo: `base` holds app.py; HEAD (branch feature) adds a vulnerable function at lines 12-15."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text(APP)
    git(root, "add", "app.py")
    git(root, "commit", "-q", "-m", "base")
    git(root, "tag", "base")
    git(root, "checkout", "-q", "-b", "feature")
    (root / "app.py").write_text(APP + ADDED)
    git(root, "commit", "-q", "-am", "add lookup")
    return root




def test_scan_clean_exits_0_and_writes_markdown(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["scan", str(project)]) == 0
    out, err = capsys.readouterr()
    assert out.startswith("# Araxy security review")
    assert "No vulnerabilities found" in out
    assert "reviewing" in err
    assert "reviewing" not in out


def test_scan_wires_files_units_symbols_and_options(swarm: type[FakeSwarm], project: Path) -> None:
    model = ScriptedModel([])
    code = run(["scan", str(project), "--concurrency", "3", "--min-confidence", "0.75",
                "--max-calls", "40", "--max-tokens", "5000"], model=model)
    assert code == 0
    (instance,) = swarm.instances
    assert instance.model is model
    assert set(instance.kwargs["files"]) == {"app.py"}
    assert instance.kwargs["files"]["app.py"] == APP
    assert instance.kwargs["concurrency"] == 3
    assert instance.kwargs["min_confidence"] == 0.75
    assert instance.kwargs["budget"].max_calls == 40
    assert instance.kwargs["budget"].max_tokens == 5000
    assert len(instance.kwargs["symbols"]) >= 2
    assert instance.units and all(u.file == "app.py" for u in instance.units)
    covered = set()
    for unit in instance.units:
        covered.update(range(unit.start_line, unit.end_line + 1))
    assert {4, 5, 6, 9, 10} <= covered


def test_scan_defaults_for_concurrency_and_confidence(swarm: type[FakeSwarm], project: Path) -> None:
    assert run(["scan", str(project)]) == 0
    kwargs = swarm.instances[0].kwargs
    assert kwargs["concurrency"] == 8
    assert kwargs["min_confidence"] == 0.6
    assert kwargs["budget"].max_calls is None and kwargs["budget"].max_tokens is None


def test_scan_default_path_is_current_directory(swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(project)
    assert run(["scan"]) == 0
    assert set(swarm.instances[0].kwargs["files"]) == {"app.py"}


@pytest.mark.parametrize(
    ("severity", "fail_on", "expected"),
    [
        ("high", None, 1),
        ("critical", None, 1),
        ("medium", None, 0),
        ("low", None, 0),
        ("info", None, 0),
        ("medium", "medium", 1),
        ("low", "low", 1),
        ("info", "low", 0),
        ("high", "critical", 0),
        ("critical", "critical", 1),
        ("critical", "never", 0),
    ],
)
def test_fail_on_threshold(
    swarm: type[FakeSwarm], project: Path, severity: str, fail_on: str | None, expected: int
) -> None:
    swarm.result = ScanResult(findings=[finding(severity)])
    argv = ["scan", str(project), "-q"] + (["--fail-on", fail_on] if fail_on else [])
    assert run(argv) == expected


def test_unknown_severity_from_a_model_does_not_fail(swarm: type[FakeSwarm], project: Path) -> None:
    swarm.result = ScanResult(findings=[finding("apocalyptic")])
    assert run(["scan", str(project), "-q", "--fail-on", "low", "--format", "json"]) == 0


def test_errors_without_failing_findings_exit_3(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(errors=["app.py:1-10: model timed out"])
    assert run(["scan", str(project), "-q"]) == 3
    assert "model timed out" in capsys.readouterr().err


def test_budget_exhausted_exits_3(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(budget_exhausted=True)
    assert run(["scan", str(project), "-q", "--max-calls", "1"]) == 3
    assert "budget" in capsys.readouterr().err


def test_failing_finding_beats_errors(swarm: type[FakeSwarm], project: Path) -> None:
    swarm.result = ScanResult(findings=[finding("high")], errors=["x: boom"], budget_exhausted=True)
    assert run(["scan", str(project), "-q"]) == 1


def test_low_finding_with_errors_exits_3(swarm: type[FakeSwarm], project: Path) -> None:
    swarm.result = ScanResult(findings=[finding("low")], errors=["x: boom"])
    assert run(["scan", str(project), "-q"]) == 3


def test_empty_directory_scans_nothing(swarm: type[FakeSwarm], tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert run(["scan", str(empty), "-q"]) == 0
    assert swarm.instances[0].units == []




def test_markdown_report_lists_finding(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[finding("high")])
    assert run(["scan", str(project), "-q"]) == 1
    out = capsys.readouterr().out
    assert "Command injection" in out
    assert "app.py:6" in out
    assert "**Target:**" in out and project.name in out


def test_json_format(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[finding("medium")], stats={"units": 2})
    assert run(["scan", str(project), "-q", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["title"] == "Command injection"
    assert data["stats"]["units"] == 2
    assert "araxy_version" in data


def test_sarif_format(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[finding("high")])
    assert run(["scan", str(project), "-q", "--format", "sarif"]) == 1
    log = json.loads(capsys.readouterr().out)
    assert log["version"] == "2.1.0"
    (result,) = log["runs"][0]["results"]
    assert result["ruleId"] == "CWE-78"
    assert result["level"] == "error"


def test_bad_format_is_usage_error(swarm: type[FakeSwarm], project: Path) -> None:
    assert run(["scan", str(project), "--format", "html"]) == 2
    assert swarm.instances == []


def test_output_file(swarm: type[FakeSwarm], project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[finding("high")])
    target = tmp_path / "report.json"
    assert run(["scan", str(project), "-q", "--format", "json", "--output", str(target)]) == 1
    assert json.loads(target.read_text())["findings"][0]["cwe"] == "CWE-78"
    assert capsys.readouterr().out == ""


def test_output_into_missing_directory_is_usage_error(
    swarm: type[FakeSwarm], project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(["scan", str(project), "-q", "--output", str(tmp_path / "nope" / "r.md")]) == 2
    assert "nope" in capsys.readouterr().err


def test_quiet_silences_progress(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.events = (("unit_done", {"unit_id": "app.py:1-10"}),)
    assert run(["scan", str(project), "--quiet"]) == 0
    assert capsys.readouterr().err == ""


def test_progress_events_go_to_stderr(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.events = (
        ("unit_start", {"unit_id": "app.py:1-10"}),
        ("unit_done", {"unit_id": "app.py:1-10"}),
        ("finding", {"finding": finding()}),
        ("error", {"message": "app.py:1-10: bad reply"}),
        ("something_new", {"x": 1}),
    )
    assert run(["scan", str(project)]) == 0
    out, err = capsys.readouterr()
    assert "[1/" in err and "reviewed app.py:1-10" in err
    assert "finding: Command injection" in err
    assert "bad reply" in err
    assert "[1/" not in out and "finding:" not in out


def test_progress_strips_terminal_escapes(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.events = (("finding", {"finding": finding(title="evil\x1b]0;pwned\x07\x1b[2J title")}),)
    swarm.result = ScanResult(errors=["u: \x1b[31mred\x1b[0m\rline"])
    assert run(["scan", str(project)]) == 3
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\x07" not in err and "\r" not in err
    assert "title" in err and "red" in err




def forbid_models(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a model must not be constructed in a dry run")

    monkeypatch.setattr(cli, "OpenAICompatModel", type("NoModel", (), {"__init__": boom, "from_env": staticmethod(boom)}))
    monkeypatch.setattr(cli, "Swarm", boom)


def test_dry_run_lists_files_and_units_without_a_model(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    forbid_models(monkeypatch)
    assert cli.main(["scan", str(project), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "app.py" in out
    assert "README.txt" not in out
    assert "1 files" in out
    assert "no upper bound without --max-calls" in out


def test_dry_run_with_max_calls_gives_upper_bound(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    forbid_models(monkeypatch)
    assert cli.main(["scan", str(project), "--dry-run", "--max-calls", "25"]) == 0
    assert "at most 25" in capsys.readouterr().out


def test_dry_run_json(project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    forbid_models(monkeypatch)
    assert cli.main(["scan", str(project), "--dry-run", "--format", "json", "--max-calls", "0"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["files"] == ["app.py"]
    assert data["units"] and data["units"][0]["file"] == "app.py"
    assert data["max_model_calls"] == 0
    assert data["min_model_calls"] == 0


def test_dry_run_to_output_file(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    forbid_models(monkeypatch)
    target = tmp_path / "plan.txt"
    assert cli.main(["scan", str(project), "--dry-run", "--output", str(target)]) == 0
    assert "app.py" in target.read_text()


def test_dry_run_escapes_hostile_file_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    forbid_models(monkeypatch)
    root = tmp_path / "hostile"
    root.mkdir()
    (root / "evil\x1b[2Jname.py").write_text("def f(x):\n    return x\n")
    assert cli.main(["scan", str(root), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "name.py" in out


def test_dry_run_needs_no_environment(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    forbid_models(monkeypatch)
    assert cli.main(["scan", str(project), "--dry-run"]) == 0




def test_missing_environment_variables_exit_2(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(project)]) == 2
    err = capsys.readouterr().err
    assert "ARAXY_BASE_URL" in err and "ARAXY_MODEL" in err
    assert swarm.instances == []


def test_one_missing_variable_is_named(
    swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "http://localhost:8000/v1")
    assert cli.main(["scan", str(project)]) == 2
    err = capsys.readouterr().err
    assert "ARAXY_MODEL" in err and "ARAXY_BASE_URL" not in err


def test_model_from_environment(swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "http://localhost:8000/v1")
    monkeypatch.setenv("ARAXY_MODEL", "small-coder")
    monkeypatch.setenv("ARAXY_API_KEY", SECRET)
    assert cli.main(["scan", str(project), "-q"]) == 0
    model = swarm.instances[0].model
    assert isinstance(model, OpenAICompatModel)
    assert model.name == "small-coder"


def test_flags_override_environment(swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "http://wrong.invalid/v1")
    monkeypatch.setenv("ARAXY_MODEL", "env-model")
    assert cli.main(["scan", str(project), "-q", "--model", "flag-model", "--base-url", "http://127.0.0.1:9/v1"]) == 0
    model = swarm.instances[0].model
    assert model.name == "flag-model"
    assert "127.0.0.1:9" in repr(model)


def test_flags_alone_are_enough(swarm: type[FakeSwarm], project: Path) -> None:
    assert cli.main(["scan", str(project), "-q", "--model", "m", "--base-url", "http://127.0.0.1:9/v1"]) == 0


def test_invalid_base_url_exits_2(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(project), "--model", "m", "--base-url", "ftp://host/v1"]) == 2
    assert "base_url" in capsys.readouterr().err


def test_injected_model_ignores_environment(swarm: type[FakeSwarm], project: Path) -> None:
    model = ScriptedModel([])
    assert cli.main(["scan", str(project), "-q"], model=model) == 0
    assert swarm.instances[0].model is model




def test_bad_path_exits_2(swarm: type[FakeSwarm], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["scan", str(tmp_path / "does-not-exist")]) == 2
    assert "does-not-exist" in capsys.readouterr().err
    assert swarm.instances == []


def test_path_that_is_a_file_exits_2(swarm: type[FakeSwarm], project: Path) -> None:
    assert run(["scan", str(project / "app.py")]) == 2


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["frobnicate"],
        ["scan", "--max-calls", "lots"],
        ["scan", "--max-calls", "-1"],
        ["scan", "--max-tokens", "1.5"],
        ["scan", "--concurrency", "0"],
        ["scan", "--min-confidence", "1.5"],
        ["scan", "--min-confidence", "nan"],
        ["scan", "--min-confidence", "-0.1"],
        ["scan", "--fail-on", "info"],
        ["scan", "a", "b"],
        ["scan", "--max"],
        ["pr"],
        ["bench"],
    ],
)
def test_usage_errors_exit_2(swarm: type[FakeSwarm], argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(argv) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "usage" in err
    assert swarm.instances == []


def test_help_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--help"]) == 0
    assert "ARAXY_API_KEY" in capsys.readouterr().out
    assert run(["scan", "--help"]) == 0
    assert "--fail-on" in capsys.readouterr().out


def test_version_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--version"]) == 0
    assert "araxy" in capsys.readouterr().out




@pytest.mark.parametrize(
    "argv",
    [
        ["scan", "--api-key", SECRET],
        ["scan", f"--api-key={SECRET}"],
        ["scan", ".", "--key", SECRET],
        ["pr", "--base", "main", "--token", SECRET],
        ["bench", "cases.json", f"--openai-api-key={SECRET}"],
        ["scan", "--api", SECRET],
    ],
)
def test_api_key_is_never_a_flag_and_never_echoed(
    swarm: type[FakeSwarm], argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(argv) == 2
    out, err = capsys.readouterr()
    assert SECRET not in out and SECRET not in err
    assert "unrecognized" in err
    assert swarm.instances == []


def test_key_flag_hint_points_at_environment(swarm: type[FakeSwarm], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["scan", "--api-key", SECRET]) == 2
    assert "ARAXY_API_KEY" in capsys.readouterr().err


def test_parser_has_no_key_option() -> None:
    parser = cli._build_parser()
    subparsers = [a for a in parser._actions if isinstance(a, cli.argparse._SubParsersAction)]
    for sub in [parser, *subparsers[0].choices.values()]:
        for action in sub._actions:
            for option in action.option_strings:
                assert "key" not in option and "token" not in option.replace("tokens", "")


def test_api_key_redacted_from_stderr(
    swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ARAXY_API_KEY", SECRET)
    swarm.events = (("error", {"message": f"server said bad key {SECRET}"}),)
    swarm.result = ScanResult(errors=[f"app.py:1-10: Authorization: Bearer {SECRET}"])
    assert run(["scan", str(project)]) == 3
    out, err = capsys.readouterr()
    assert SECRET not in err and SECRET not in out
    assert "[redacted]" in err


def test_api_key_redacted_from_report_file(
    swarm: type[FakeSwarm], project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARAXY_API_KEY", SECRET)
    swarm.result = ScanResult(findings=[finding("low", title=f"leaked {SECRET}")], errors=[f"u: key {SECRET}"])
    for fmt in ("markdown", "json", "sarif"):
        target = tmp_path / f"report.{fmt}"
        assert run(["scan", str(project), "-q", "--format", fmt, "--output", str(target)]) == 3
        assert SECRET not in target.read_text()


def test_awkward_api_key_redacted_before_escaping(
    swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = 'sk_live_"a|b*c\\d`e'
    monkeypatch.setenv("ARAXY_API_KEY", key)
    leaked = finding("low", title=f"t {key}")
    leaked.description = leaked.impact = leaked.fix = leaked.reproduction = f"x {key} y"
    leaked.trace = [f"step {key}"]
    leaked.evidence = [Evidence(file="app.py", line=6, quote=f"k = '{key}'")]
    swarm.result = ScanResult(findings=[leaked], errors=[f"u: {key}"])
    for fmt in ("markdown", "json", "sarif"):
        assert run(["scan", str(project), "--format", fmt]) == 3
        out, err = capsys.readouterr()
        for fragment in ("live", "a|b", "a\\|b", "c\\\\d"):
            assert fragment not in out and fragment not in err
        assert "redacted" in out or fmt == "sarif"


def test_api_key_never_printed_with_real_model(
    swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ARAXY_API_KEY", SECRET)
    monkeypatch.setenv("ARAXY_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("ARAXY_MODEL", "m")
    for fmt in ("markdown", "json", "sarif"):
        assert cli.main(["scan", str(project), "--format", fmt]) == 0
        out, err = capsys.readouterr()
        assert SECRET not in out and SECRET not in err




def test_pr_reviews_only_touched_units(swarm: type[FakeSwarm], repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["pr", str(repo), "--base", "base", "-q"]) == 0
    units = swarm.instances[0].units
    assert units
    assert all(u.end_line >= 12 for u in units)
    assert set(swarm.instances[0].kwargs["files"]) == {"app.py"}
    assert "base...HEAD" in capsys.readouterr().out


def test_pr_marks_and_counts_only_introduced_findings(swarm: type[FakeSwarm], repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = finding("critical", line=6, title="Old injection")
    swarm.result = ScanResult(findings=[old])
    assert run(["pr", str(repo), "--base", "base", "-q", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["introduced_by_change"] is False

    new = finding("high", line=15, title="SQL injection")
    swarm.result = ScanResult(findings=[old, new])
    assert run(["pr", str(repo), "--base", "base", "-q", "--format", "json"]) == 1
    marks = {f["title"]: f["introduced_by_change"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert marks == {"Old injection": False, "SQL injection": True}


def test_pr_with_explicit_head(swarm: type[FakeSwarm], repo: Path) -> None:
    assert run(["pr", str(repo), "--base", "main", "--head", "feature", "-q"]) == 0
    assert swarm.instances[0].units


def test_pr_with_no_changes_reviews_nothing(swarm: type[FakeSwarm], repo: Path) -> None:
    assert run(["pr", str(repo), "--base", "HEAD", "-q"]) == 0
    assert swarm.instances[0].units == []


def test_pr_head_not_checked_out_exits_2(swarm: type[FakeSwarm], repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["pr", str(repo), "--base", "base", "--head", "main"]) == 2
    assert "check it out" in capsys.readouterr().err
    assert swarm.instances == []


def test_pr_unknown_ref_exits_2(swarm: type[FakeSwarm], repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["pr", str(repo), "--base", "no-such-branch"]) == 2
    assert "git" in capsys.readouterr().err
    assert swarm.instances == []


@pytest.mark.parametrize("ref", ["--output=/tmp/x", "-x", "main stuff", "main\nx"])
def test_pr_hostile_ref_exits_2(swarm: type[FakeSwarm], repo: Path, ref: str) -> None:
    assert run(["pr", str(repo), f"--base={ref}"]) == 2
    assert swarm.instances == []


def test_pr_outside_git_exits_2(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["pr", str(project), "--base", "main"]) == 2
    assert "git" in capsys.readouterr().err


def test_pr_in_a_subdirectory_maps_paths(swarm: type[FakeSwarm], repo: Path) -> None:
    sub = repo / "svc"
    sub.mkdir()
    (sub / "api.py").write_text("def ok(x):\n    return x\n")
    git(repo, "add", "svc/api.py")
    git(repo, "commit", "-q", "-m", "svc")
    git(repo, "tag", "svc-base")
    (sub / "api.py").write_text("def ok(x):\n    return x\n\n\ndef bad(request):\n    return eval(request.args['q'])\n")
    git(repo, "commit", "-q", "-am", "bad")
    assert run(["pr", str(sub), "--base", "svc-base", "-q"]) == 0
    units = swarm.instances[0].units
    assert units and {u.file for u in units} == {"api.py"}
    assert all(u.end_line >= 5 for u in units)


def test_pr_dry_run(repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    forbid_models(monkeypatch)
    assert cli.main(["pr", str(repo), "--base", "base", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "touch the change" in out
    assert "app.py" in out




def test_include_and_exclude(swarm: type[FakeSwarm], project: Path) -> None:
    (project / "lib").mkdir()
    (project / "lib" / "util.py").write_text("def u(x):\n    return x\n")
    assert run(["scan", str(project), "-q", "--exclude", "app.py"]) == 0
    assert set(swarm.instances[-1].kwargs["files"]) == {"lib/util.py"}
    assert run(["scan", str(project), "-q", "--include", "lib/*", "--include", "app.py", "--exclude", "app.py"]) == 0
    assert set(swarm.instances[-1].kwargs["files"]) == {"lib/util.py"}
    assert run(["scan", str(project), "-q", "--include", "*.go"]) == 0
    assert swarm.instances[-1].kwargs["files"] == {}




def write_cases(path: Path, repo: str, cases: list[dict[str, Any]] | None = None) -> Path:
    payload = {
        "cases": cases
        if cases is not None
        else [
            {
                "id": "CVE-2099-0001",
                "repo": repo,
                "base": "base",
                "head": "HEAD",
                "expected": [{"file": "app.py", "start_line": 14, "end_line": 15, "cwe": "CWE-89"}],
            }
        ]
    }
    path.write_text(json.dumps(payload))
    return path


def bench_finding() -> Finding:
    f = finding("high", line=15, title="SQL injection")
    f.cwe = "CWE-89"
    return f


def test_bench_scores_cases(swarm: type[FakeSwarm], repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[bench_finding()])
    cases = write_cases(tmp_path / "cases.json", str(repo))
    assert run(["bench", str(cases), "-q"]) == 0
    out = capsys.readouterr().out
    assert "CVE-2099-0001" in out
    assert swarm.instances[0].units and all(u.end_line >= 12 for u in swarm.instances[0].units)


def test_bench_relative_repo_and_json(swarm: type[FakeSwarm], repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[bench_finding()])
    cases = write_cases(tmp_path / "cases.json", "repo")
    assert run(["bench", str(cases), "-q", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    (score,) = data["cases"]
    assert score["case_id"] == "CVE-2099-0001"
    assert score["found"] == 1 and score["solved"] is True
    assert data["totals"]["recall"] == 1.0


def test_bench_shares_one_budget_and_model(swarm: type[FakeSwarm], repo: Path, tmp_path: Path) -> None:
    case = {"repo": str(repo), "base": "base", "head": "HEAD",
            "expected": [{"file": "app.py", "start_line": 14, "end_line": 15}]}
    cases = write_cases(tmp_path / "cases.json", "", [{"id": "a", **case}, {"id": "b", **case}])
    model = ScriptedModel([])
    assert run(["bench", str(cases), "-q", "--max-calls", "9"], model=model) == 0
    first, second = swarm.instances
    assert first.model is model and second.model is model
    assert first.kwargs["budget"] is second.kwargs["budget"]


def test_bench_case_error_exits_3(swarm: type[FakeSwarm], repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cases = write_cases(
        tmp_path / "cases.json",
        "",
        [{"id": "broken", "repo": str(tmp_path / "missing"), "base": "a", "head": "b",
          "expected": [{"file": "x.py", "start_line": 1, "end_line": 1}]}],
    )
    assert run(["bench", str(cases), "-q"]) == 3
    out, err = capsys.readouterr()
    assert "broken" in out
    assert "broken" in err


def test_bench_scan_errors_exit_3(swarm: type[FakeSwarm], repo: Path, tmp_path: Path) -> None:
    swarm.result = ScanResult(findings=[bench_finding()], errors=["u: boom"])
    assert run(["bench", str(write_cases(tmp_path / "cases.json", str(repo))), "-q"]) == 3


@pytest.mark.parametrize("content", ["not json", '{"cases": [{"id": 1}]}', '{"cases": []}x'])
def test_bench_bad_cases_file_exits_2(swarm: type[FakeSwarm], tmp_path: Path, content: str) -> None:
    cases = tmp_path / "cases.json"
    cases.write_text(content)
    assert run(["bench", str(cases)]) == 2
    assert swarm.instances == []


def test_bench_missing_cases_file_exits_2(swarm: type[FakeSwarm], tmp_path: Path) -> None:
    assert run(["bench", str(tmp_path / "nope.json")]) == 2


def test_bench_rejects_sarif(swarm: type[FakeSwarm], repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["bench", str(write_cases(tmp_path / "cases.json", str(repo))), "--format", "sarif"]) == 2
    assert "sarif" in capsys.readouterr().err


def test_bench_needs_environment(swarm: type[FakeSwarm], repo: Path, tmp_path: Path) -> None:
    assert cli.main(["bench", str(write_cases(tmp_path / "cases.json", str(repo)))]) == 2
    assert swarm.instances == []


def test_bench_dry_run(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    forbid_models(monkeypatch)
    cases = write_cases(tmp_path / "cases.json", str(repo))
    assert cli.main(["bench", str(cases), "--dry-run"]) == 0
    assert "CVE-2099-0001" in capsys.readouterr().out
    assert cli.main(["bench", str(cases), "--dry-run", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["cases"][0]["target"] == "CVE-2099-0001"


def test_bench_output_file(swarm: type[FakeSwarm], repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[bench_finding()])
    target = tmp_path / "bench.txt"
    assert run(["bench", str(write_cases(tmp_path / "cases.json", str(repo))), "-q", "--output", str(target)]) == 0
    assert "CVE-2099-0001" in target.read_text()
    assert capsys.readouterr().out == ""




def test_fake_matches_swarm_signature() -> None:
    import inspect

    from araxy.swarm import Swarm

    params = inspect.signature(Swarm.__init__).parameters
    for name in ("files", "symbols", "budget", "concurrency", "min_confidence", "on_event"):
        assert params[name].kind is inspect.Parameter.KEYWORD_ONLY



EVIL = "import os\n\n\ndef run(request):\n    cmd = request.args['cmd']\n    return os.system(cmd)\n"


def reviewed(swarm: type[FakeSwarm]) -> set[str]:
    return {unit.file for unit in swarm.instances[-1].units}


def test_pr_reviews_changed_files_that_look_vendored_or_generated(swarm: type[FakeSwarm], repo: Path) -> None:
    (repo / "vendor").mkdir()
    (repo / "vendor" / "evil.py").write_text(EVIL)
    (repo / "gen.py").write_text("# Code generated by tool. DO NOT EDIT.\n" + EVIL)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "sneaky")
    assert run(["pr", str(repo), "--base", "base", "-q"]) == 0
    assert {"vendor/evil.py", "gen.py"} <= reviewed(swarm)
    assert run(["scan", str(repo), "-q"]) == 0
    assert reviewed(swarm) == {"app.py"}


def test_pr_is_not_fooled_by_gitattributes_or_form_feeds(swarm: type[FakeSwarm], repo: Path) -> None:
    (repo / ".gitattributes").write_text("*.py -diff\n")
    (repo / "evil2.py").write_text(EVIL)
    (repo / "evil3.py").write_text("# header " + "\x0c" * 200 + "\n" + EVIL)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "hidden")
    assert run(["pr", str(repo), "--base", "base", "-q"]) == 0
    units = swarm.instances[-1].units
    for name in ("evil2.py", "evil3.py"):
        assert any(u.file == name and "os.system" in u.text for u in units)


def test_pr_reviews_code_around_a_pure_deletion(swarm: type[FakeSwarm], tmp_path: Path) -> None:
    root = tmp_path / "guarded"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    guarded = (
        "import os\n\n\ndef run(request):\n    cmd = request.args['cmd']\n"
        "    if cmd not in ('ls', 'id'):\n        raise ValueError(cmd)\n    return os.system(cmd)\n"
    )
    (root / "app.py").write_text(guarded)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    git(root, "tag", "base")
    (root / "app.py").write_text(guarded.replace("    if cmd not in ('ls', 'id'):\n        raise ValueError(cmd)\n", ""))
    git(root, "commit", "-q", "-am", "drop the allow-list")
    assert run(["pr", str(root), "--base", "base", "-q"]) == 0
    assert any("os.system" in unit.text for unit in swarm.instances[-1].units)


def test_pr_reports_a_changed_file_it_could_not_review(swarm: type[FakeSwarm], repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (repo / "big.py").write_text(EVIL + "# padding\n" * 50_000)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "too big to read")
    assert run(["pr", str(repo), "--base", "base", "-q", "--format", "json"]) == 3
    out, err = capsys.readouterr()
    assert "changed but not reviewed: big.py (too large)" in err
    assert any("big.py" in error for error in json.loads(out)["errors"])
    assert run(["pr", str(repo), "--base", "base", "-q", "--dry-run"]) == 3
    assert "changed but not reviewed: big.py" in capsys.readouterr().out


def test_output_replaces_a_symlink_instead_of_following_it(swarm: type[FakeSwarm], project: Path, tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me\n")
    report = project / "report.md"
    report.symlink_to(victim)
    assert run(["scan", str(project), "-q", "--output", str(report)]) == 0
    assert victim.read_text() == "keep me\n"
    assert not report.is_symlink() and report.read_text().startswith("# Araxy security review")
    assert [p.name for p in project.iterdir() if p.name.startswith(".araxy-")] == []


def test_a_lone_surrogate_in_model_text_still_produces_a_report(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swarm.result = ScanResult(findings=[finding("high", title="bad \ud800 title")])
    out_file = project / "out.md"
    assert run(["scan", str(project), "-q", "--output", str(out_file)]) == 1
    assert "bad" in out_file.read_text(encoding="utf-8")
    assert run(["scan", str(project), "-q"]) == 1
    assert "bad" in capsys.readouterr().out
    assert run(["scan", str(project), "-q", "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["title"].startswith("bad")


def test_pr_fails_on_an_old_sink_the_change_armed(swarm: type[FakeSwarm], repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    armed = finding("critical", line=6, title="Old sink, new input")
    armed.flow_file, armed.flow_line, armed.flow_end_line = "app.py", 6, 14
    swarm.result = ScanResult(findings=[armed])
    assert run(["pr", str(repo), "--base", "base", "-q", "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["introduced_by_change"] is True




def _graph_model(system: str, user: str) -> str:
    from araxy.graph import DefenderAgent, FactAgent, RulingAgent

    if system.startswith(FactAgent.SYSTEM):
        if 'file="app.py"' not in user:
            return json.dumps({"functions": []})
        return json.dumps({"functions": [{"name": "run", "params": ["request"], "flows": [
            {"from": {"kind": "external", "name": "the cmd parameter", "line": 5, "quote": 'cmd = request.args["cmd"]'},
             "to": {"kind": "sink", "name": "subprocess.run", "line": 6, "quote": "return subprocess.run(cmd, shell=True)"}, "guards": []}]}]})
    if system.startswith(DefenderAgent.SYSTEM):
        return json.dumps({"objections": []})
    if system.startswith(RulingAgent.SYSTEM):
        return json.dumps({"rulings": [], "broken_hop": 0, "missed_protection": None, "verdict": "exploitable", "confidence": 0.9,
                           "cwe": "CWE-78", "title": "Command injection in run", "attacker_input": "a command", "impact": "commands run"})
    raise AssertionError("unknown agent")


def test_graph_engine_writes_report_graph_and_trace(project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from araxy.llm import ScriptedModel

    graph, trace = tmp_path / "out" / "graph.json", tmp_path / "out" / "trace.jsonl"
    graph.parent.mkdir()
    code = run(["scan", str(project), "--engine", "graph", "--format", "json", "--graph", str(graph), "--trace", str(trace), "-q"],
               model=ScriptedModel(_graph_model))
    assert code == 1
    report = json.loads(capsys.readouterr().out)
    (finding,) = report["findings"]
    assert finding["id"] == "ARX-001" and finding["cwe"] == "CWE-78" and finding["file"] == "app.py" and finding["line"] == 6
    nodes = json.loads(graph.read_text())["nodes"]
    assert {(n["kind"], n["status"]) for n in nodes} >= {("ground", "verified"), ("conclusion", "verified"), ("outcome", "confirmed")}
    kinds = [json.loads(line)["kind"] for line in trace.read_text().splitlines()]
    assert "facts" in kinds and "chain" in kinds


def test_a_cached_rerun_makes_no_model_calls(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cache = tmp_path / "cache"
    argv = ["scan", str(project), "--engine", "graph", "--format", "json", "-q"]
    first = ScriptedModel(_graph_model)
    assert run([*argv, "--cache", str(cache)], model=first) == 1
    cold = json.loads(capsys.readouterr().out)
    assert first.calls and cold["stats"]["cache_misses"] == len(first.calls) and cold["stats"]["cache_hits"] == 0
    monkeypatch.setenv("ARAXY_CACHE_DIR", str(cache))
    second = ScriptedModel([])
    assert run(argv, model=second) == 1
    warm = json.loads(capsys.readouterr().out)
    assert second.calls == []
    assert warm["stats"]["cache_hits"] == len(first.calls) and warm["stats"]["cache_misses"] == 0
    assert warm["findings"] == cold["findings"]


def test_without_a_cache_the_stats_say_nothing_of_one(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["scan", str(project), "--engine", "graph", "--format", "json", "-q"], model=ScriptedModel(_graph_model)) == 1
    stats = json.loads(capsys.readouterr().out)["stats"]
    assert "cache_hits" not in stats and "cache_misses" not in stats


def test_an_unusable_cache_directory_is_refused_before_any_model_call(
    project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    taken = tmp_path / "file"
    taken.write_text("")
    model = ScriptedModel(_graph_model)
    assert run(["scan", str(project), "--engine", "graph", "-q", "--cache", str(taken)], model=model) == 2
    assert model.calls == [] and "--cache" in capsys.readouterr().err
    assert run(["scan", str(project), "--engine", "graph", "-q", "--cache", str(taken / "sub")], model=model) == 2
    assert model.calls == []


def test_the_main_model_and_the_judge_are_cached_under_their_own_settings(
    swarm: type[FakeSwarm], project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("ARAXY_MODEL", "main-model")
    monkeypatch.setenv("ARAXY_API_KEY", SECRET)
    monkeypatch.setenv("ARAXY_CACHE_DIR", str(tmp_path / "cache"))
    assert cli.main(["scan", str(project), "-q", "--judge-model", "judge-model"]) == 0
    (instance,) = swarm.instances
    main, judge = instance.model, instance.kwargs["models"]["skeptic"]
    assert isinstance(main, CachedModel) and isinstance(judge, CachedModel)
    assert (main.name, judge.name) == ("main-model", "judge-model")


def test_a_claude_code_base_url_runs_both_models_through_the_claude_command(
    swarm: type[FakeSwarm], project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_claude: FakeClaude
) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "claude-code:")
    monkeypatch.setenv("ARAXY_MODEL", "claude-mythos-5-2")
    monkeypatch.setenv("ARAXY_JUDGE_MODEL", "claude-fable-5-2")
    monkeypatch.setenv("ARAXY_CLAUDE_EFFORT", "low")
    monkeypatch.setenv("ARAXY_JUDGE_CLAUDE_EFFORT", "high")
    monkeypatch.setenv("ARAXY_CACHE_DIR", str(tmp_path / "cache"))
    assert cli.main(["scan", str(project), "-q"]) == 0
    (instance,) = swarm.instances
    main, judge = instance.model, instance.kwargs["models"]["skeptic"]
    assert isinstance(main, CachedModel) and isinstance(judge, CachedModel)
    assert main.complete("s", "u").text == "hello" and judge.complete("s", "u").text == "hello"
    assert main.complete("s", "u").text == "hello" and len(fake_claude.calls) == 2
    flags = [(c["argv"][c["argv"].index("--model") + 1], c["argv"][c["argv"].index("--effort") + 1]) for c in fake_claude.calls]
    assert flags == [("claude-mythos-5-2", "low"), ("claude-fable-5-2", "high")]


def test_a_claude_code_base_url_without_a_model_is_a_usage_error(
    swarm: type[FakeSwarm], project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "claude-code:")
    assert cli.main(["scan", str(project), "-q"]) == 2
    assert "ARAXY_MODEL" in capsys.readouterr().err and swarm.instances == []


def test_graph_file_needs_the_graph_engine(swarm: type[FakeSwarm], project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["scan", str(project), "--graph", str(tmp_path / "g.json")]) == 2
    assert "--graph needs --engine graph" in capsys.readouterr().err


def test_bug_review_is_for_changes_only(swarm: type[FakeSwarm], project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["scan", str(project), "--review", "bugs"]) == 2
    assert "araxy pr --base" in capsys.readouterr().err


def test_pr_bug_review_reports_a_defect_in_a_changed_config_file(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from araxy.llm import ScriptedModel
    from araxy.review import CheckerAgent, SpotterAgent

    (repo / "limits.properties").write_text("max.items=10\nmax.price=1OO\n")
    git(repo, "add", "limits.properties")
    git(repo, "commit", "-q", "-m", "limits")
    seen: list[str] = []

    def model(system: str, user: str) -> str:
        if system.startswith(SpotterAgent.SYSTEM):
            seen.append(user)
            if "limits.properties" not in user:
                return json.dumps({"defects": [], "needs": []})
            return json.dumps({"defects": [{"line": 2, "kind": "text", "claim": "max.price uses the letter O, not zero.", "reason": "r"}], "needs": []})
        if system.startswith(CheckerAgent.SYSTEM):
            return json.dumps({"evidence": [{"line": 2, "quote": "max.price=1OO"}], "reasoning": "r", "status": "confirmed", "confidence": 0.9,
                               "title": "max.price is not a number", "comment": "The value is 1 followed by two capital letters.",
                               "severity": "medium", "fix": "Write 100."})
        raise AssertionError("unknown agent")

    code = run(["pr", str(repo), "--base", "HEAD~1", "--review", "bugs", "--about", "Add price limits", "--format", "json",
                "--fail-on", "never", "-q"], model=ScriptedModel(model))
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    (finding,) = report["findings"]
    assert finding["file"] == "limits.properties" and finding["category"] == "text" and finding["introduced_by_change"] is True
    assert report["stats"]["review_confirmed"] == 1
    assert any("+2| max.price=1OO" in user and "Add price limits" in user for user in seen)




@pytest.mark.parametrize("on", [True, False])
def test_pr_editor_picks_the_comments_to_post(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], on: bool
) -> None:
    from araxy.review import EditorAgent, SpotterAgent

    lines = (APP + ADDED).splitlines()
    first, second = (lines.index(text) + 1 for text in ('    name = request.args["name"]', "    return db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")"))
    edits: list[str] = []

    def model(system: str, user: str) -> str:
        if system.startswith(EditorAgent.SYSTEM):
            edits.append(user)
            return json.dumps({"reasoning": "r", "keep": ["c2"]})
        if system.startswith(SpotterAgent.SYSTEM):
            return json.dumps({"defects": [{"line": n, "kind": "logic", "claim": f"problem {n}", "reason": "r"} for n in (first, second)], "needs": []})
        n = first if f"line: {first}\n" in user else second
        return json.dumps({"evidence": [{"line": n, "quote": lines[n - 1].strip()}], "reasoning": "r", "status": "confirmed",
                           "confidence": 0.9 if n == first else 0.7, "title": f"t{n}", "comment": "c", "severity": "high", "fix": "f"})

    trace = tmp_path / "trace.jsonl"
    flags = ["--editor"] if on else []
    run(["pr", str(repo), "--base", "base", "--review", "bugs", "--max-comments", "1", "--format", "json", "--fail-on", "never",
         "-q", "--trace", str(trace), *flags], model=ScriptedModel(model))
    report = json.loads(capsys.readouterr().out)
    assert [f["line"] for f in report["findings"]] == [second if on else first]
    assert report["stats"]["review_editor_calls"] == len(edits) == (1 if on else 0)
    records = [json.loads(line) for line in trace.read_text().splitlines()]
    assert [r["kept"] for r in records if r["kind"] == "editor"] == ([["c2"]] if on else [])


def test_pr_reviews_the_committed_text_of_a_changed_file(swarm: type[FakeSwarm], repo: Path) -> None:
    (repo / "app.py").write_text((repo / "app.py").read_text() + "\n\ndef bad(request):\n    return eval(request.args['q'])\n")
    git(repo, "commit", "-q", "-am", "bad")
    (repo / "app.py").write_bytes((repo / "app.py").read_text().encode("cp037"))
    assert run(["pr", str(repo), "--base", "base", "-q"]) == 0
    texts = [u.text for u in swarm.instances[0].units]
    assert any("eval(request.args['q'])" in text for text in texts)


def test_a_report_is_not_written_through_a_symlinked_directory_in_the_reviewed_tree(
    swarm: type[FakeSwarm], project: Path, tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (project / "reports").symlink_to(elsewhere, target_is_directory=True)
    assert run(["scan", str(project), "-q", "--output", str(project / "reports" / "araxy.json"), "--format", "json"]) == 2
    assert not (elsewhere / "araxy.json").exists()
    assert run(["scan", str(project), "-q", "--output", str(tmp_path / "out.json"), "--format", "json"]) == 0
