"""Getting well-formed JSON out of small models, which often wrap it in prose or fences. STUB."""
from __future__ import annotations

from typing import Any

from .budget import Budget
from .llm import ChatModel


class JSONParseError(ValueError):
    """No JSON value could be found in the text."""


def extract_json(text: str) -> Any:
    """Return the first JSON object or array in `text`.

    Must cope with: a bare value; a ```json fenced block; prose before and after; a
    <think>...</think> preamble; trailing commas; braces inside strings. Raises JSONParseError.
    """
    raise NotImplementedError


def validate(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Check `value` against a small subset of JSON Schema; return human-readable errors ([] = valid).

    Supported keywords: type (a name or a list of names: object, array, string, integer, number,
    boolean, null), properties, required, items, enum, minimum, maximum, minLength, maxItems.
    Unknown keywords are ignored. Extra object keys are allowed. bool is not an integer.
    Each error names the path, e.g. "$.flows[0].sink_line: expected integer, got string".
    """
    raise NotImplementedError


def ask_json(
    model: ChatModel,
    system: str,
    user: str,
    schema: dict[str, Any],
    *,
    retries: int = 2,
    max_tokens: int = 1500,
    budget: Budget | None = None,
) -> dict[str, Any]:
    """Ask `model` and return a dict that satisfies `schema`.

    Before each call: `budget.reserve()` if a budget is given (let BudgetExceeded propagate).
    After each call: `budget.charge(completion)`. Calls use json_mode=True, temperature 0.
    If the reply does not parse or does not validate, ask again (up to `retries` more times),
    appending to the user message what was wrong and the bad reply (truncated to ~2000 chars).
    Raise LLMError (chained) when every attempt fails. The schema root must be type object.
    """
    raise NotImplementedError
