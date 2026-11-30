"""The agent review engine (araxy.agent_review), with a fake `claude` runner in place of the model."""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from araxy import cli
from araxy.agent_review import Settings, Weights, review
from araxy.llm import LLMError

OPUS, MYTHOS = "claude-opus-5-5", "claude-mythos-5-2"
TITLE = "Cache user lookups"
BASE_APP = "def lookup(users, name):\n    return users[name]\n"
HEAD_APP = "CACHE = {}\n\n\ndef lookup(users, name):\n    CACHE[name] = users.get(name)\n    return CACHE[name]\n"
LIB = "def helper():\n    return 1\n"

# The sentence each lens prompt opens with, from the prompts the pipeline was tuned on.
OPENINGS = {
    "general": "You are reviewing a pull request. Pull request title:",
    "behaviour": "You are reviewing a pull request by comparing behaviour before and after it.",
    "contracts": "You are reviewing a pull request for broken contracts.",
    "siblings": "You are reviewing a pull request by comparing new code with the code around it.",
    "intent": "You are reviewing a pull request against what it sets out to do.",
    "security": "You are reviewing a pull request for security problems.",
    "details": "You are doing a detailed line-by-line review of a pull request.",
    "gaps": "You are the last reviewer on a pull request.",
}


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=root, capture_output=True, text=True, timeout=30, check=True,
    ).stdout


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """`base` has app.py and lib.py; `feature` changes app.py and adds "new dir/new file.py"."""
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text(BASE_APP)
    (root / "lib.py").write_text(LIB)
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "base")
    git(root, "tag", "base")
    git(root, "checkout", "-q", "-b", "feature")
    (root / "app.py").write_text(HEAD_APP)
    (root / "new dir").mkdir()
    (root / "new dir" / "new file.py").write_text("X = 1\n")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "cache")
    git(root, "checkout", "-q", "main")
    return root


def reply(output: dict[str, Any] | None, *, cost: float = 0.25, is_error: bool = False) -> str:
    doc: dict[str, Any] = {"type": "result", "is_error": is_error, "result": "done", "total_cost_usd": cost,
                           "usage": {"input_tokens": 10, "cache_creation_input_tokens": 1, "cache_read_input_tokens": 2,
                                     "output_tokens": 4}}
    if output is not None:
        doc["structured_output"] = output
    return json.dumps(doc)


def comment(file: str, line: int, title: str, confidence: float, severity: str = "high") -> dict[str, Any]:
    return {"file": file, "line": line, "title": title, "description": f"{title}, explained.",
            "severity": severity, "confidence": confidence}


def flag(cmd: Sequence[str], name: str) -> str | None:
    return cmd[cmd.index(name) + 1] if name in cmd else None


class FakeClaude:
    """A runner that answers like `claude -p`, by the kind of call, and records every call."""

    def __init__(self, lenses: Mapping[str, Any] | None = None, merge: Any = None, ranks: Mapping[str, Any] | None = None):
        self.lenses = dict(lenses or {})
        self.merge = merge
        self.ranks = dict(ranks or {})
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def lens_of(self, prompt: str, model: str | None) -> str:
        for name, opening in OPENINGS.items():
            if prompt.startswith(opening):
                return "mythos" if name == "general" and model == MYTHOS else name
        raise AssertionError(f"unknown prompt: {prompt[:80]!r}")

    def __call__(self, cmd: Sequence[str], prompt: str, cwd: str, env: Mapping[str, str]) -> str:
        model = flag(cmd, "--model")
        call: dict[str, Any] = {"cmd": list(cmd), "prompt": prompt, "cwd": cwd, "env": dict(env), "model": model,
                                "entries": os.listdir(cwd)}
        if prompt.startswith("Below are"):
            call["kind"] = "merge"
            answer = self.merge
        elif prompt.startswith("A pull request titled"):
            call["kind"] = "rank"
            answer = self.ranks.get(model, {"scores": []})
        else:
            call["kind"] = "lens"
            call["lens"] = self.lens_of(prompt, model)
            call["files"] = sorted(str(p.relative_to(cwd)) for p in Path(cwd).rglob("*"))
            call["snapshot"] = {name: (Path(cwd) / name).read_bytes() for name in call["files"] if (Path(cwd) / name).is_file()}
            answer = self.lenses.get(call["lens"], {"findings": []})
        with self._lock:
            self.calls.append(call)
            if isinstance(answer, list):  # a list of replies, one per attempt
                answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if callable(answer):
            answer = answer(call)
        return answer if isinstance(answer, str) else reply(answer)

    def of(self, kind: str) -> list[dict[str, Any]]:
        return [c for c in self.calls if c["kind"] == kind]


def run(repo: Path, fake: FakeClaude, **settings: Any) -> Any:
    sleeps: list[float] = []
    result = review(repo, "base", "feature", about=TITLE, settings=Settings(**settings), runner=fake,
                    sleep=sleeps.append, environ={"PATH": os.environ["PATH"]})
    result.sleeps = sleeps
    return result


def canned() -> FakeClaude:
    """Three lenses report one cache defect, general also a minor one in lib.py; the merge groups them."""
    return FakeClaude(
        lenses={
            "general": {"findings": [comment("app.py", 5, "Cache keeps None", 0.9),
                                     comment("lib.py", 2, "Helper returns a constant", 0.4, "low")]},
            "behaviour": {"findings": [comment("app.py", 6, "Missing user is cached forever", 0.7)]},
            "mythos": lambda call: reply({"findings": [comment(f"{call['cwd']}/app.py", 5, "Stale None in cache", 0.8)]}),
        },
        # pool order: general 0 and 1, behaviour 2, mythos 3
        merge={"groups": [{"members": [0, 2, 3], "best": 2}, {"members": [1], "best": 1}]},
        # Mythos ranks alone; Opus's scores would change every importance if it were asked
        ranks={OPUS: {"scores": [{"id": 0, "p": 0.1}, {"id": 1, "p": 0.9}]},
               MYTHOS: {"scores": [{"id": 0, "p": 0.6}, {"id": 1, "p": 0.1}]}},
    )


def p_of(importance: float, support: int, rank: int, top: int) -> float:
    """fit.py's features with the shipped weights."""
    w = Weights.load().weights
    x = (1.0, importance, support / 8, 1 / (1 + rank), support / top)
    return 1 / (1 + math.exp(-sum(a * b for a, b in zip(w, x))))


def test_each_lens_sees_the_head_tree_the_diff_the_title_and_the_base_versions_but_no_git(repo: Path) -> None:
    fake = FakeClaude()
    run(repo, fake)
    lens = fake.of("lens")[0]
    snap = lens["snapshot"]
    assert snap["app.py"] == HEAD_APP.encode() and snap["lib.py"] == LIB.encode()
    assert snap["new dir/new file.py"] == b"X = 1\n"
    assert snap[".araxy-pr/diff.patch"].decode() == git(repo, "diff", "base", "feature")
    assert snap[".araxy-pr/title.txt"] == f"{TITLE}\n".encode()
    assert snap[".araxy-pr/base/app.py"] == BASE_APP.encode()
    assert ".araxy-pr/base/new dir/new file.py" not in snap and ".araxy-pr/base/lib.py" not in snap
    assert not any(part == ".git" for name in lens["files"] for part in Path(name).parts)


def test_a_subdirectory_still_snapshots_the_whole_repository(repo: Path) -> None:
    fake = FakeClaude()
    (repo / "sub").mkdir()
    review(repo / "sub", "base", "feature", runner=fake, settings=Settings(lenses=("general",)))
    snap = fake.of("lens")[0]["snapshot"]
    assert snap["app.py"] == HEAD_APP.encode() and snap[".araxy-pr/base/app.py"] == BASE_APP.encode()


def test_the_default_lenses_run_sealed_with_read_only_tools_on_their_models(repo: Path) -> None:
    fake = FakeClaude()
    run(repo, fake)
    lenses = {c["lens"]: c for c in fake.of("lens")}
    assert sorted(lenses) == sorted(["general", "behaviour", "contracts", "siblings", "intent", "security", "details", "mythos"])
    for name, call in lenses.items():
        cmd = call["cmd"]
        model, effort = (MYTHOS, "medium") if name == "mythos" else (OPUS, "high")
        assert cmd[:2] == ["claude", "-p"]
        assert (flag(cmd, "--model"), flag(cmd, "--effort")) == (model, effort)
        assert flag(cmd, "--tools") == flag(cmd, "--allowedTools") == "Read,Grep,Glob"
        assert flag(cmd, "--setting-sources") == "" and flag(cmd, "--output-format") == "json"
        for switch in ("--restricted", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
            assert switch in cmd
        assert json.loads(flag(cmd, "--json-schema"))["required"] == ["findings"]
        assert call["env"]["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
        assert ".araxy-pr" in call["entries"]
        assert f"Pull request title: {TITLE}" in call["prompt"] and "{" not in call["prompt"]
    assert lenses["mythos"]["prompt"] == lenses["general"]["prompt"]


def test_merge_and_rank_run_without_tools_on_the_pooled_comments(repo: Path) -> None:
    fake = canned()
    run(repo, fake)
    [merge] = fake.of("merge")
    assert flag(merge["cmd"], "--tools") == "" and "--allowedTools" not in merge["cmd"]
    assert (merge["model"], flag(merge["cmd"], "--effort")) == (OPUS, None)
    assert merge["entries"] == []
    assert "Below are 4 review comments" in merge["prompt"] and "from 0 to 3" in merge["prompt"]
    assert "[2] `app.py` line 6: Missing user is cached forever Missing user is cached forever, explained." in merge["prompt"]
    ranks = fake.of("rank")
    assert [(c["model"], flag(c["cmd"], "--effort")) for c in ranks] == [(MYTHOS, "medium")] * 3
    assert all(flag(c["cmd"], "--tools") == "" and c["entries"] == [] for c in ranks)
    prompt = ranks[0]["prompt"]
    assert prompt.startswith(f'A pull request titled "{TITLE}"')
    assert prompt.index("[0] `app.py` line 6: Missing user") < prompt.index("[1] `lib.py` line 2: Helper")


def test_a_defect_is_posted_with_its_best_member_support_importance_and_p(repo: Path) -> None:
    result = run(repo, canned())
    [finding] = result.findings
    assert (finding.id, finding.file, finding.line, finding.title) == ("ARX-001", "app.py", 6, "Missing user is cached forever")
    assert (finding.severity, finding.confidence, finding.introduced_by_change) == ("high", 0.7, True)
    scores = result.stats["agent_scores"]["ARX-001"]
    assert scores["support"] == 3 and scores["importance"] == pytest.approx(0.6)
    assert scores["p"] == pytest.approx(p_of(0.6, 3, 0, 3), abs=1e-4)
    assert "`app.py` line 5: Stale None in cache" in finding.trace[-1]  # the snapshot path is made relative
    assert finding.trace[0].startswith("agents: p 0.74, importance 0.60, found by 3 of 8 lenses")
    assert result.stats["llm_calls"] == 8 + 1 + 3 and result.stats["cost_usd"] == pytest.approx(12 * 0.25)
    assert (result.stats["comments"], result.stats["defects"], result.stats["posted"]) == (4, 2, 1)
    assert result.errors == []


def test_a_lower_threshold_posts_more_defects_in_order_of_p(repo: Path) -> None:
    result = run(repo, canned(), threshold=0.1)
    assert [(f.id, f.file) for f in result.findings] == [("ARX-001", "app.py"), ("ARX-002", "lib.py")]
    assert result.stats["agent_scores"]["ARX-002"]["p"] == pytest.approx(p_of(0.1, 1, 1, 3), abs=1e-4)
    assert 0.1 < p_of(0.1, 1, 1, 3) < 0.3 < p_of(0.6, 3, 0, 3)


def test_a_bad_reply_is_retried_and_a_lens_that_never_answers_is_an_error(repo: Path) -> None:
    fake = canned()
    fake.lenses["general"] = ["not json", reply(None, is_error=True), fake.lenses["general"]]
    fake.lenses["details"] = ["still not json"]
    result = run(repo, fake)
    assert len([c for c in fake.of("lens") if c["lens"] == "general"]) == 3
    assert len([c for c in fake.of("lens") if c["lens"] == "details"]) == 3
    assert sorted(result.sleeps) == [20, 20, 40, 40]
    assert result.stats["comments"] == 4
    assert len(result.errors) == 1 and result.errors[0].startswith("lens details: no usable reply after 3 attempts")


def test_a_failed_merge_keeps_every_comment_and_failed_rankers_leave_importance_unknown(repo: Path) -> None:
    fake = canned()
    fake.merge = "nope"
    fake.ranks = {MYTHOS: "nope"}
    result = run(repo, fake, threshold=0.0)
    assert result.stats["defects"] == 4
    assert {s["importance"] for s in result.stats["agent_scores"].values()} == {-1.0}
    assert [e.split(":")[0] for e in result.errors] == ["merge"] + [f"ranker {MYTHOS}"] * 3


def test_the_gaps_lens_runs_after_a_first_merge_with_the_known_defects(repo: Path) -> None:
    fake = canned()
    fake.lenses["gaps"] = {"findings": [comment("lib.py", 1, "Helper is unused", 0.5)]}
    fake.merge = lambda call: reply({"groups": [{"members": [0, 2, 3], "best": 2}]})
    run(repo, fake, lenses=("general", "behaviour", "mythos", "gaps"))
    [gaps] = [c for c in fake.of("lens") if c["lens"] == "gaps"]
    first, second = fake.of("merge")
    assert fake.calls.index(first) < fake.calls.index(gaps) < fake.calls.index(second)
    assert "1. `app.py` line 6: Missing user is cached forever\n2. `lib.py` line 2: Helper returns a constant" in gaps["prompt"]
    assert "Below are 5 review comments" in second["prompt"] and "[4] `lib.py` line 1: Helper is unused" in second["prompt"]


def test_the_snapshot_is_removed_afterwards_even_when_a_call_fails(repo: Path) -> None:
    fake = canned()
    run(repo, fake)
    assert not os.path.exists(fake.of("lens")[0]["cwd"])

    def broken(cmd: Sequence[str], prompt: str, cwd: str, env: Mapping[str, str]) -> str:
        broken.cwd = cwd  # type: ignore[attr-defined]
        raise LLMError("the 'claude' command was not found")

    with pytest.raises(LLMError):
        review(repo, "base", "feature", runner=broken, settings=Settings(lenses=("general",)))
    assert not os.path.exists(broken.cwd)  # type: ignore[attr-defined]


@pytest.mark.parametrize("model", [
    {"weights": [1, 2, 3, 4, 5], "rich": True, "npass": 8},
    {"weights": [1, 2, 3], "rich": False, "npass": 8},
    {"weights": [1, 2, 3, 4, 5], "rich": False, "npass": 0},
    [1, 2, 3, 4, 5],
])
def test_a_posting_model_of_the_wrong_shape_is_refused(tmp_path: Path, model: Any) -> None:
    path = tmp_path / "MODEL.json"
    path.write_text(json.dumps(model))
    with pytest.raises(ValueError):
        Weights.load(path)


def test_the_shipped_posting_model_is_the_placeholder_fit() -> None:
    assert Weights.load() == Weights((-2.291603703070402, 3.2801716139757544, 0.5038896768525342, 1.050423086361637, 0.12838302393498607), 8)


FAKE_CLAUDE = '''#!{python}
import json, os, sys
prompt = sys.stdin.read()
argv = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(json.dumps(argv) + "\\n")
if prompt.startswith("Below are"):
    out = {{"groups": [{{"members": [0, 1], "best": 0}}]}}
elif prompt.startswith("A pull request titled"):
    out = {{"scores": [{{"id": 0, "p": 0.9}}]}}
elif argv[argv.index("--model") + 1] == "claude-mythos-5-2" or prompt.startswith("You are reviewing a pull request for broken contracts"):
    out = {{"findings": [{{"file": "app.py", "line": 5, "title": "Cache keeps None", "description": "It does.",
                           "severity": "high", "confidence": 0.8}}]}}
else:
    out = {{"findings": []}}
print(json.dumps({{"is_error": False, "result": "", "structured_output": out, "total_cost_usd": 0.5}}))
'''


@pytest.fixture
def claude_on_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "bin"
    directory.mkdir()
    script = directory / "claude"
    script.write_text(FAKE_CLAUDE.format(python=sys.executable))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_CALLS", str(tmp_path / "calls.jsonl"))
    for name in ("ARAXY_MODEL", "ARAXY_BASE_URL", "ARAXY_JUDGE_MODEL", "ARAXY_CLAUDE_EFFORT", "ARAXY_JUDGE_CLAUDE_EFFORT"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path / "calls.jsonl"


def test_araxy_pr_with_the_agents_engine_writes_the_usual_report(
    repo: Path, tmp_path: Path, claude_on_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "report.json"
    code = cli.main(["pr", str(repo), "--base", "base", "--head", "feature", "--engine", "agents", "--about", TITLE,
                     "--format", "json", "--output", str(out), "-q"])
    report = json.loads(out.read_text())
    assert code == cli.EXIT_FINDINGS
    [finding] = report["findings"]
    assert (finding["file"], finding["line"], finding["severity"], finding["introduced_by_change"]) == ("app.py", 5, "high", True)
    assert report["stats"]["agent_scores"]["ARX-001"]["support"] == 2
    assert report["stats"]["cost_usd"] == pytest.approx(0.5 * (8 + 1 + 3))
    assert len(claude_on_path.read_text().splitlines()) == 12
    assert cli.main(["pr", str(repo), "--base", "base", "--head", "feature", "--engine", "agents",
                     "--fail-on", "never", "--output", str(out), "-q"]) == cli.EXIT_CLEAN


def test_agents_engine_options_choose_lenses_models_threshold_and_weights(
    repo: Path, tmp_path: Path, claude_on_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    weights = tmp_path / "MODEL.json"
    weights.write_text(json.dumps({"weights": [-9, 0, 0, 0, 0], "rich": False, "npass": 8}))
    monkeypatch.setenv("ARAXY_BASE_URL", "claude-code:")
    monkeypatch.setenv("ARAXY_JUDGE_MODEL", "claude-other")
    monkeypatch.setenv("ARAXY_CLAUDE_EFFORT", "max")
    out = tmp_path / "report.json"
    code = cli.main(["pr", str(repo), "--base", "base", "--head", "feature", "--engine", "agents", "-q",
                     "--lenses", "general,contracts", "--model", "claude-x", "--weights", str(weights),
                     "--threshold", "0.0", "--format", "json", "--output", str(out)])
    assert code == cli.EXIT_FINDINGS and len(json.loads(out.read_text())["findings"]) == 1
    calls = [json.loads(line) for line in claude_on_path.read_text().splitlines()]
    models = sorted((flag(c, "--model"), str(flag(c, "--effort"))) for c in calls)
    assert models == [("claude-other", "medium")] * 3 + [("claude-x", "max")] * 2


@pytest.mark.parametrize("argv, message", [
    (["scan", "{repo}", "--engine", "agents"], "araxy pr"),
    (["pr", "{repo}", "--base", "base", "--engine", "agents", "--dry-run"], "--dry-run"),
    (["pr", "{repo}", "--base", "base", "--engine", "agents", "--max-calls", "3"], "--max-calls"),
    (["pr", "{repo}", "--base", "base", "--engine", "agents", "--lenses", "general,nosuch"], "nosuch"),
    (["pr", "{repo}", "--base", "base", "--engine", "agents", "--weights", "/nonexistent/MODEL.json"], "posting model"),
])
def test_agents_engine_usage_errors(
    repo: Path, claude_on_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str], message: str
) -> None:
    assert cli.main([a.format(repo=repo) for a in argv]) == cli.EXIT_USAGE
    assert message in capsys.readouterr().err
    assert not claude_on_path.exists()
