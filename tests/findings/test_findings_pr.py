"""Proven defects on the `araxy pr` path, one failing test each. They pass once the defect is fixed.

Every test drives the public entry points (`cli.main`, `Scope`) against a temporary git repo, with
a scripted model that records the prompts it is sent. No network, no real model.
"""
from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from araxy import cli
from araxy.llm import ScriptedModel
from araxy.scope import Scope, ScopeError


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false",
         "-c", "core.autocrlf=false", *args],
        cwd=root, capture_output=True, timeout=30, check=True,
    )


def _repo(root: Path, base: Mapping[str, str | bytes], head: Mapping[str, str | bytes]) -> Path:
    """A git repo whose tag `base` holds `base` and whose HEAD holds `head`."""
    root.mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")

    def write(files: Mapping[str, str | bytes]) -> None:
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))

    write(base)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    _git(root, "tag", "base")
    write(head)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "head")
    return root


class _Reviewers:
    """A scripted spotter and checker. `spots` is the list of defects the spotter reports for every
    unit; `check(user)` is the checker's JSON reply. Prompts are kept for the test to read."""

    def __init__(self, spots: list[dict[str, Any]] | None = None, check: Callable[[str], dict[str, Any]] | None = None):
        self.spotter_prompts: list[str] = []
        self.checker_prompts: list[str] = []
        self._spots = spots or []
        self._check = check
        self.model = ScriptedModel(self._reply)

    def _reply(self, system: str, user: str) -> str:
        if "<suspect>" in user:
            self.checker_prompts.append(user)
            assert self._check is not None, "the checker was called but the test gave it no reply"
            return json.dumps(self._check(user))
        self.spotter_prompts.append(user)
        return json.dumps({"defects": self._spots, "needs": []})

    def spotter_prompt_for(self, path: str) -> str:
        (prompt,) = [p for p in self.spotter_prompts if f'<code file="{path}"' in p]
        return prompt


def _review(root: Path, reviewers: _Reviewers, capsys: pytest.CaptureFixture[str], *flags: str) -> dict[str, Any]:
    """`araxy pr --review bugs` on the repo; the JSON report."""
    cli.main(["pr", str(root), "--base", "base", "--review", "bugs", "--format", "json", "-q", *flags],
             model=reviewers.model)
    return json.loads(capsys.readouterr().out)


def _function(name: str, steps: int = 88) -> str:
    """A function about 90 lines long, so two of them do not share one review unit."""
    return f"def {name}(x):\n" + "".join(f"    x = x + {i}\n" for i in range(steps)) + "    return x\n"


# ------------------------------------------------------------------------------------------------


def test_P1_deleted_line_outside_every_unit_is_still_shown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """ARAXY_ARCHITECTURE.md: 'The spotter reads one changed unit. ... deleted lines are listed above the code.'"""
    a, b = _function("a"), _function("b")
    scenarios = {
        # the deleted statement stood in the blank gap between two units
        "gap between units": ("register_deleted_gap_marker(a)", a + "\n\nregister_deleted_gap_marker(a)\n\n\n" + b, a + "\n\n\n" + b),
        # it was the first line of the file, and the first unit starts below it
        "start of file": ("import deleted_start_marker", "import deleted_start_marker\n\n\n" + a + "\n\n\n" + b, "\n\n" + a + "\n\n\n" + b),
        # it was after the last unit, with blank lines left behind
        "end of file": ("deleted_end_marker()", a + "\n\n\n" + b + "\n\n\n\nif x:\n    deleted_end_marker()\n", a + "\n\n\n" + b + "\n\n\n\n"),
    }
    never_shown = []
    for name, (marker, before, after) in scenarios.items():
        reviewers = _Reviewers()
        root = _repo(tmp_path / name.replace(" ", "_"), {"m.py": before}, {"m.py": after})
        _review(root, reviewers, capsys)
        assert reviewers.spotter_prompts, f"{name}: the change selected no unit to review"
        if not any(marker in prompt for prompt in reviewers.spotter_prompts):
            never_shown.append(name)
    assert not never_shown, f"deleted lines were shown to no reviewer: {never_shown}"


def test_P2_removed_lines_of_a_crlf_file_carry_no_cr_marker(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """types.split_lines: 'A trailing "\\r" (Windows line ending) is removed from each line'; the <code> lines of a CRLF file show no [CR]."""
    before = "def f(x):\r\n    if x is None:\r\n        raise ValueError\r\n    return x + 1\r\n"
    after = "def f(x):\r\n    return x + 1\r\n"
    reviewers = _Reviewers()
    root = _repo(tmp_path / "repo", {"m.py": before.encode()}, {"m.py": after.encode()})
    _review(root, reviewers, capsys)
    prompt = reviewers.spotter_prompt_for("m.py")
    assert "raise ValueError" in prompt, "the deleted line is not shown at all"
    assert "[CR]" not in prompt, "a Windows line ending is shown as a stray [CR] on every deleted line"


def test_P3_strong_defect_on_an_unchanged_line_the_change_breaks_counts_as_introduced(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """review.py ReviewSwarm: 'A finding's flow span is its whole unit'; the --strong spotter reports defects 'on unchanged lines that the change breaks'."""
    filler = "".join(f"def helper{i}(x):\n    return x + {i}\n\n\n" for i in range(60))
    before = "def total(items):\n    return sum(items)\n\n\n" + filler + "def report(items):\n    return total(items, 0)\n"
    after = before.replace("def total(items):", "def total(items, start, step):").replace("return sum(items)", "return sum(items) + start")
    call_line = after.split("\n").index("    return total(items, 0)") + 1
    assert call_line > 200, "the broken caller must be far from the change"
    reviewers = _Reviewers(
        spots=[{"line": call_line, "kind": "api", "claim": "report() calls total() with two arguments", "reason": "total now needs three"}],
        check=lambda user: {
            "evidence": [{"line": call_line, "quote": "return total(items, 0)"}], "reasoning": "total takes three arguments now",
            "status": "confirmed", "confidence": 0.9, "title": "total() called with too few arguments",
            "comment": "report() passes two arguments to total(), which now takes three.", "severity": "high", "fix": "pass start and step",
        },
    )
    root = _repo(tmp_path / "repo", {"m.py": before}, {"m.py": after})
    report = _review(root, reviewers, capsys, "--strong")
    (finding,) = report["findings"]
    assert finding["line"] == call_line
    assert finding["introduced_by_change"] is True, "the change that broke this line is in the same file, so it introduced the defect"
    assert any("def total(items, start, step)" in prompt for prompt in reviewers.checker_prompts), "the checker never sees the changed signature"


def test_P4_evidence_from_a_context_callee_snippet_is_credited_to_the_callee_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """review.py CheckerAgent.run: 'Evidence gets its file from whichever of the unit or a context snippet holds the line.'"""
    util = "def first(items):\n    return items[0]\n"
    before = "from util import first\n\n\ndef label(items):\n    name = first(items)\n    return name.upper()\n"
    after = before.replace("name = first(items)", "name = first(items or [])")
    reviewers = _Reviewers(
        spots=[{"line": 5, "kind": "crash", "claim": "first([]) raises IndexError", "reason": "first() indexes [0]"}],
        check=lambda user: {
            "evidence": [{"line": 2, "quote": "return items[0]"}], "reasoning": "first() does items[0] on an empty list",
            "status": "confirmed", "confidence": 0.9, "title": "IndexError on empty items",
            "comment": "first(items or []) passes [] and first() indexes it.", "severity": "high", "fix": "guard the empty list",
        },
    )
    root = _repo(tmp_path / "repo", {"util.py": util, "m.py": before}, {"util.py": util, "m.py": after})
    report = _review(root, reviewers, capsys, "--spotter-context")
    assert any('file="util.py"' in prompt for prompt in reviewers.checker_prompts), "setup: the callee must be in the checker's context"
    assert report["findings"], f"the only evidence is a line of the callee, which was dropped: {report['stats']}"
    evidence = {(e["file"], e["line"]) for e in report["findings"][0]["evidence"]}
    assert evidence == {("util.py", 2)}


def test_P5_strong_other_changes_include_files_the_pr_only_deleted_lines_from(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """review.py _overview: 'what the change did in its other files, so cross-file breaks are visible'."""
    validators = "def validate(x):\n    if x is None:\n        raise ValueError('x required')\n    return x\n"
    views = "from validators import validate\n\n\ndef handle(req):\n    return validate(req.x).strip()\n"
    reviewers = _Reviewers()
    root = _repo(
        tmp_path / "repo",
        {"validators.py": validators, "views.py": views},
        {"validators.py": "def validate(x):\n    return x\n", "views.py": views.replace("handle(req)", "handle(req, extra=None)")},
    )
    _review(root, reviewers, capsys, "--strong")
    prompt = reviewers.spotter_prompt_for("views.py")
    assert "raise ValueError('x required')" in prompt, "the validation the PR deleted from validators.py is not shown with the rest of the PR"


@pytest.mark.skipif(sys.platform == "win32", reason="a colon in a file name is not allowed on Windows")
def test_P6_scope_accepts_a_root_level_file_named_with_a_colon(tmp_path: Path) -> None:
    """scope.py Scope.resolve: 'The real path of `relative` under the root'; it refuses only absolute paths, '..' and escapes."""
    scope = Scope(tmp_path)
    try:
        resolved, problem = scope.resolve("a:b.py"), ""
    except ScopeError as exc:
        resolved, problem = None, str(exc)
    assert resolved == scope.root / "a:b.py", f"a regular POSIX file name was refused: {problem}"
