"""A spending limit shared by every agent in a scan."""
from __future__ import annotations

import threading
from typing import Any

from .llm import Completion


class BudgetExceeded(Exception):
    """The scan has spent its allowance of model calls or tokens."""


def _check_limit(name: str, value: int | None) -> int | None:
    """Return a valid limit (None or a non-negative int) or raise ValueError/TypeError."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int or None, not {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value}")
    return value


def _token_count(value: Any) -> int:
    """A reported token count as a non-negative int; anything unusable counts as 0."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if value != value or value in (float("inf"), float("-inf")):
        return 0
    return max(0, int(value))


class Budget:
    """Thread-safe counters with optional hard limits.

    `reserve()` is called before a model call: it raises BudgetExceeded when a limit is already
    reached, otherwise counts the call. `charge(completion)` is called after, and adds its tokens.
    `max_tokens` limits prompt + completion tokens together. None means unlimited.
    """

    def __init__(self, max_calls: int | None = None, max_tokens: int | None = None):
        self.max_calls = _check_limit("max_calls", max_calls)
        self.max_tokens = _check_limit("max_tokens", max_tokens)
        self._lock = threading.Lock()
        self._calls = 0
        self._prompt_tokens = 0
        self._completion_tokens = 0

    def _exhausted_locked(self) -> bool:
        """The exhaustion test; the caller must hold the lock."""
        if self.max_calls is not None and self._calls >= self.max_calls:
            return True
        tokens = self._prompt_tokens + self._completion_tokens
        return self.max_tokens is not None and tokens >= self.max_tokens

    def reserve(self) -> None:
        """Count one model call, or raise BudgetExceeded if a limit is already reached."""
        with self._lock:
            if self._exhausted_locked():
                raise BudgetExceeded(
                    f"budget spent: {self._calls} calls, "
                    f"{self._prompt_tokens + self._completion_tokens} tokens"
                )
            self._calls += 1

    def charge(self, completion: Completion) -> None:
        """Add a finished call's tokens. Never raises for going over; the next reserve() does."""
        prompt = _token_count(getattr(completion, "prompt_tokens", 0))
        completion_tokens = _token_count(getattr(completion, "completion_tokens", 0))
        with self._lock:
            self._prompt_tokens += prompt
            self._completion_tokens += completion_tokens

    @property
    def calls(self) -> int:
        with self._lock:
            return self._calls

    @property
    def prompt_tokens(self) -> int:
        with self._lock:
            return self._prompt_tokens

    @property
    def completion_tokens(self) -> int:
        with self._lock:
            return self._completion_tokens

    @property
    def exhausted(self) -> bool:
        """True once a limit has been reached."""
        with self._lock:
            return self._exhausted_locked()

    def cost(self, usd_per_million_prompt: float, usd_per_million_completion: float) -> float:
        """What the tokens used so far cost at the given prices, in USD."""
        if usd_per_million_prompt < 0 or usd_per_million_completion < 0:
            raise ValueError("prices must be >= 0")
        with self._lock:
            prompt, completion = self._prompt_tokens, self._completion_tokens
        return (prompt * usd_per_million_prompt + completion * usd_per_million_completion) / 1_000_000

    def summary(self) -> dict[str, Any]:
        """{"llm_calls": int, "prompt_tokens": int, "completion_tokens": int}"""
        with self._lock:
            return {
                "llm_calls": self._calls,
                "prompt_tokens": self._prompt_tokens,
                "completion_tokens": self._completion_tokens,
            }
