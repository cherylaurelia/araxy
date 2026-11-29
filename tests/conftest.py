"""Shared fixtures."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = '''#!{python}
import json, os, sys
state = os.environ["FAKE_CLAUDE_DIR"]
calls = os.path.join(state, "calls.jsonl")
with open(calls, "a") as f:
    f.write(json.dumps({{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "cwd": os.getcwd(),
                        "cwd_entries": os.listdir("."),
                        "auto_memory_off": os.environ.get("CLAUDE_CODE_DISABLE_AUTO_MEMORY")}}) + "\\n")
with open(calls) as f:
    n = sum(1 for _ in f)
with open(os.path.join(state, "replies.json")) as f:
    replies = json.load(f)
stdout, code, stderr = replies[min(n, len(replies)) - 1]
sys.stdout.write(stdout)
sys.stderr.write(stderr)
sys.exit(code)
'''


def claude_json(text: str = "hello", *, is_error: bool = False, **usage: int) -> str:
    """Output shaped like `claude -p --output-format json`."""
    counts = {"input_tokens": 3, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 5, **usage}
    return json.dumps({"type": "result", "subtype": "success", "is_error": is_error, "result": text,
                       "usage": counts, "total_cost_usd": 0.001})


class FakeClaude:
    """A `claude` executable on PATH that records each call and plays back prepared replies."""

    def __init__(self, directory: Path):
        self.directory = directory
        self.reply(claude_json())

    def reply(self, *replies: str | tuple[str, int, str]) -> None:
        """Each reply is stdout, or (stdout, exit code, stderr); the last one repeats."""
        rows = [r if isinstance(r, tuple) else (r, 0, "") for r in replies]
        (self.directory / "replies.json").write_text(json.dumps(rows))

    @property
    def calls(self) -> list[dict[str, Any]]:
        path = self.directory / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def fake_claude(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeClaude:
    directory = tmp_path / "fake-claude"
    directory.mkdir()
    script = directory / "claude"
    script.write_text(_SCRIPT.format(python=sys.executable))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("FAKE_CLAUDE_DIR", str(directory))
    return FakeClaude(directory)
