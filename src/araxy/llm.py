"""The one interface Araxy needs from a language model, and a scripted stand-in for tests.

Araxy is model-agnostic by design: the swarm is built for small, cheap, open-weight models, so
nothing outside a provider module may assume a particular vendor.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


class LLMError(Exception):
    """The model could not be reached, or would not give a usable answer."""


class CreditsExhausted(LLMError):
    """The provider refused the call because the account has run out of credit.

    A model that raises it raises it again on every later call without sending a request, so
    a scan stops spending as soon as the money is gone.
    """


@dataclass(frozen=True)
class Completion:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    truncated: bool = False


@runtime_checkable
class ChatModel(Protocol):
    """A chat model: one system message, one user message, one reply. Must be safe to call from threads."""

    name: str

    def complete(
        self,
        system: str,
        user: str,
        *,
        json_mode: bool = False,
        max_tokens: int = 2000,
        temperature: float = 0.0,
    ) -> Completion: ...


class ScriptedModel:
    """A fake model for tests.

    Give it either a list of replies (returned in order; LLMError when they run out) or a function
    `(system, user) -> str`. Every call is recorded in `.calls` as `(system, user)`.
    """

    name = "scripted"

    def __init__(self, script: Sequence[str] | Callable[[str, str], str]):
        self._script = script
        self._index = 0
        self._lock = threading.Lock()
        self.calls: list[tuple[str, str]] = []

    def complete(
        self,
        system: str,
        user: str,
        *,
        json_mode: bool = False,
        max_tokens: int = 2000,
        temperature: float = 0.0,
    ) -> Completion:
        with self._lock:
            self.calls.append((system, user))
            if callable(self._script):
                text = self._script(system, user)
            else:
                if self._index >= len(self._script):
                    raise LLMError("ScriptedModel ran out of replies")
                text = self._script[self._index]
                self._index += 1
        return Completion(text=text, prompt_tokens=len(system + user) // 4, completion_tokens=len(text) // 4)
