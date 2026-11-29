"""A ChatModel that sends each call through the local `claude` command line in print mode.

It runs the models a Claude Code login can reach without an API key. Standard library only.
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from typing import Any, NoReturn

from .llm import Completion, LLMError

EFFORTS = ("low", "medium", "high", "xhigh", "max")
_RETRYABLE = ("rate limit", "rate_limit", "overloaded", "429", "529")
_EXCERPT_CHARS = 300


class ClaudeCodeModel:
    """Run `claude -p` once per call, with the system prompt as an argument and the user
    message on stdin, and return the `result` of its JSON output.

    - Each call runs in a new empty temporary directory, with no setting sources, no MCP
      servers, no slash commands, no tools, no auto memory and no saved session, so only the
      given system prompt reaches the model. `--bare` is never passed: it needs an API key.
    - `effort`, when set, is passed as `--effort` (one of EFFORTS).
    - `max_tokens`, `json_mode` and `temperature` are accepted and ignored: the command line
      has no flag for them.
    - `is_error`, a non-zero exit, output that is not the expected JSON, a missing executable
      or a run longer than `timeout` raises LLMError. A rate-limit or overload error is retried
      up to `max_retries` times with a jittered exponential backoff.
    - prompt_tokens counts input, cache-creation and cache-read tokens; completion_tokens is
      the output tokens.
    - Thread-safe. `sleep` is injectable so tests do not wait.
    """

    def __init__(
        self,
        model: str,
        *,
        effort: str | None = None,
        executable: str = "claude",
        timeout: float = 600.0,
        max_retries: int = 3,
        sleep: Callable[[float], None] | None = None,
    ):
        if not model:
            raise ValueError("model must be non-empty")
        if effort is not None and effort not in EFFORTS:
            raise ValueError(f"effort must be one of {', '.join(EFFORTS)}")
        self.name = model
        self._effort = effort
        self._executable = executable
        self._timeout = timeout
        self._max_retries = max_retries
        self._sleep = sleep if sleep is not None else time.sleep

    def __repr__(self) -> str:
        return f"ClaudeCodeModel(model={self.name!r}, effort={self._effort!r})"

    @property
    def settings(self) -> dict[str, Any]:
        """Everything besides the messages that shapes a reply: the provider, the model and the effort."""
        return {"provider": "claude-code", "model": self.name, "effort": self._effort}

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "ClaudeCodeModel":
        """Build from ARAXY_MODEL and, optionally, ARAXY_CLAUDE_EFFORT. Raise LLMError when the
        model is missing or the effort is not one of EFFORTS."""
        model = env.get("ARAXY_MODEL", "").strip()
        if not model:
            raise LLMError("missing environment variable(s): ARAXY_MODEL")
        effort = env.get("ARAXY_CLAUDE_EFFORT", "").strip() or None
        try:
            return cls(model, effort=effort)
        except ValueError as exc:
            raise LLMError(f"invalid configuration: ARAXY_CLAUDE_EFFORT: {exc}") from None

    def _command(self, system: str) -> list[str]:
        effort = ["--effort", self._effort] if self._effort else []
        return [
            self._executable, "-p", "--model", self.name,
            "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
            "--exclude-dynamic-system-prompt-sections", "--no-session-persistence",
            "--system-prompt", system, "--tools", "", "--output-format", "json", *effort,
        ]

    def complete(
        self,
        system: str,
        user: str,
        *,
        json_mode: bool = False,
        max_tokens: int = 2000,
        temperature: float = 0.0,
    ) -> Completion:
        """Send one system and one user message; return the reply text and token counts."""
        attempt = 0
        while True:
            try:
                return self._run(system, user)
            except _Retryable as exc:
                if attempt >= self._max_retries:
                    raise LLMError(f"{exc} after {attempt + 1} attempt(s)") from None
            ceiling = min(60.0, 4.0 * 2**attempt)
            self._sleep(ceiling / 2 + random.uniform(0, ceiling / 2))
            attempt += 1

    def _run(self, system: str, user: str) -> Completion:
        env = {**os.environ, "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}
        with tempfile.TemporaryDirectory(prefix="araxy-claude-") as cwd:
            try:
                done = subprocess.run(
                    self._command(system), input=user, capture_output=True, text=True,
                    cwd=cwd, env=env, timeout=self._timeout,
                )
            except FileNotFoundError:
                raise LLMError(f"{self.name}: the {self._executable!r} command was not found") from None
            except subprocess.TimeoutExpired:
                raise LLMError(f"{self.name}: no reply within {self._timeout:g}s") from None
            except OSError as exc:
                raise LLMError(f"{self.name}: cannot run {self._executable!r}: {exc}") from None
        try:
            doc = json.loads(done.stdout)
        except (ValueError, RecursionError):
            doc = None
        if not isinstance(doc, dict):
            self._fail(f"exit {done.returncode}, output is not JSON: {_excerpt(done.stdout + ' ' + done.stderr)}")
        if doc.get("is_error") or done.returncode != 0:
            self._fail(f"exit {done.returncode}: {_excerpt(str(doc.get('result', '')) + ' ' + done.stderr)}")
        text = doc.get("result")
        if not isinstance(text, str):
            self._fail(f"output has no text result: {_excerpt(done.stdout)}")
        usage = doc.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        prompt = sum(_count(usage.get(k)) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        return Completion(
            text=text,
            prompt_tokens=prompt,
            completion_tokens=_count(usage.get("output_tokens")),
            truncated=doc.get("stop_reason") == "max_tokens",
        )

    def _fail(self, detail: str) -> NoReturn:
        message = f"{self.name}: {detail}"
        if any(marker in detail.lower() for marker in _RETRYABLE):
            raise _Retryable(message)
        raise LLMError(message)


class _Retryable(LLMError):
    """A rate-limit or overload error, worth another attempt."""


def _excerpt(text: str) -> str:
    text = " ".join(text.split())
    return text[:_EXCERPT_CHARS] + ("..." if len(text) > _EXCERPT_CHARS else "")


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value
