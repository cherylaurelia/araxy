"""A spending limit shared by every agent in a scan. STUB."""
from __future__ import annotations

from typing import Any

from .llm import Completion


class BudgetExceeded(Exception):
    """The scan has spent its allowance of model calls or tokens."""


class Budget:
    """Thread-safe counters with optional hard limits.

    `reserve()` is called before a model call: it raises BudgetExceeded when a limit is already
    reached, otherwise counts the call. `charge(completion)` is called after, and adds its tokens.
    `max_tokens` limits prompt + completion tokens together. None means unlimited.
    """

    def __init__(self, max_calls: int | None = None, max_tokens: int | None = None):
        raise NotImplementedError

    def reserve(self) -> None:
        raise NotImplementedError

    def charge(self, completion: Completion) -> None:
        raise NotImplementedError

    @property
    def calls(self) -> int:
        raise NotImplementedError

    @property
    def prompt_tokens(self) -> int:
        raise NotImplementedError

    @property
    def completion_tokens(self) -> int:
        raise NotImplementedError

    @property
    def exhausted(self) -> bool:
        """True once a limit has been reached."""
        raise NotImplementedError

    def cost(self, usd_per_million_prompt: float, usd_per_million_completion: float) -> float:
        """What the tokens used so far cost at the given prices, in USD."""
        raise NotImplementedError

    def summary(self) -> dict[str, Any]:
        """{"llm_calls": int, "prompt_tokens": int, "completion_tokens": int}"""
        raise NotImplementedError
