"""Getting well-formed JSON out of small models, which often wrap it in prose or fences."""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from .llm import ChatModel, LLMError

if TYPE_CHECKING:
    from .budget import Budget


class JSONParseError(ValueError):
    """No JSON value could be found in the text."""


_THINK_PREAMBLE = re.compile(
    r"\A(?:\s*<(think|thinking)\b[^>]*>.*?</\1\s*>)+", re.IGNORECASE | re.DOTALL
)
_THINK_OPEN = re.compile(r"\A\s*<(?:think|thinking)\b[^>]*>", re.IGNORECASE)
_THINK_CLOSE = re.compile(r"</(?:think|thinking)\s*>", re.IGNORECASE)
_FENCE = re.compile(r"```[ \t]*(?:json5?|javascript|js)?[ \t]*\r?\n?(.*?)```", re.IGNORECASE | re.DOTALL)
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")

# Bound on the work one extract_json call may do, so hostile text such as tens of thousands of
# unclosed brackets cannot make it quadratic. Units are roughly characters examined: a failed
# decode costs the distance it got plus _ATTEMPT_COST (which caps attempts at a few thousand), a
# decode that nests too deeply reports no position and costs _RECURSION_COST, and removing a
# trailing comma costs the length of the text it copies.
_EFFORT = 20_000_000
_ATTEMPT_COST = 2_000
_RECURSION_COST = 20_000
_FEEDBACK_REPLY_CHARS = 2000
_FEEDBACK_MAX_ERRORS = 10


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


_DECODER = json.JSONDecoder(parse_constant=_reject_constant)


def _bodies(text: str) -> list[str]:
    """The texts worth searching, best first, with reasoning preambles removed.

    Only a leading <think> block counts as reasoning, so a tag quoted inside the answer survives.
    A closer with no opener (the opener was in the prompt template) ends the reasoning too, but
    the whole text is kept as a fallback in case that closer was quoted inside the answer.
    """
    preamble = _THINK_PREAMBLE.match(text)
    body = text[preamble.end():] if preamble else text
    if _THINK_OPEN.match(body):  # reasoning that never finished: there is no answer
        return []
    closer = _THINK_CLOSE.search(body)
    return [body[closer.end():], body] if closer else [body]


class _Effort:
    """Work left for one extract_json call."""

    def __init__(self) -> None:
        self.left = _EFFORT


def _trailing_comma(text: str, pos: int) -> int | None:
    """Index of a trailing comma the decoder failed on at `pos`, or None.

    Python 3.13+ reports the comma itself; earlier versions report the closing bracket after it.
    """
    if pos >= len(text):
        return None
    if text[pos] == ",":
        j = pos + 1
        while j < len(text) and text[j] in " \t\r\n":
            j += 1
        return pos if j < len(text) and text[j] in "}]" else None
    if text[pos] not in "}]":
        return None
    j = pos - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    return j if j >= 0 and text[j] == "," else None


def _decode_at(text: str, start: int, effort: _Effort) -> tuple[Any, int, str] | None:
    """Decode the value at `start`, removing trailing commas where the decoder trips on them.

    The decoder reports where it failed, so a comma is only removed outside strings. Returns the
    value, the index just past it and the (possibly repaired) text that index refers to.
    """
    while effort.left > 0:
        try:
            value, end = _DECODER.raw_decode(text, start)
        except json.JSONDecodeError as exc:
            effort.left -= exc.pos - start + _ATTEMPT_COST
            comma = _trailing_comma(text, exc.pos)
            if comma is None:
                return None
            effort.left -= len(text)
            text = text[:comma] + text[comma + 1:]
            continue
        except (ValueError, RecursionError):
            effort.left -= _RECURSION_COST
            return None
        return value, end, text
    return None


def _decode_whole(text: str, effort: _Effort) -> tuple[bool, Any]:
    """Parse `text` as exactly one JSON value, surrounding whitespace allowed."""
    stripped = text.strip()
    if not stripped:
        return False, None
    decoded = _decode_at(stripped, 0, effort)
    if decoded is None:
        return False, None
    value, end, repaired = decoded
    return end == len(repaired), value


def _scan(text: str, effort: _Effort) -> tuple[bool, Any]:
    """Find the first object or array in `text` that parses, from left to right."""
    for match in re.finditer(r"[{\[]", text):
        if effort.left <= 0:
            break
        decoded = _decode_at(text, match.start(), effort)
        if decoded is not None:
            return True, decoded[0]
    return False, None


def _search(body: str, effort: _Effort) -> tuple[bool, Any]:
    """Try the whole text, then each fenced block, then every bracket in order."""
    ok, value = _decode_whole(body, effort)
    if ok:
        return True, value
    for fence in _FENCE.finditer(body):
        inner = fence.group(1)
        ok, value = _decode_whole(inner, effort)
        if not ok:
            ok, value = _scan(inner, effort)
        if ok:
            return True, value
    return _scan(body, effort)


def extract_json(text: str) -> Any:
    """Return the first JSON object or array in `text`.

    Must cope with: a bare value; a ```json fenced block; prose before and after; a
    <think>...</think> preamble; trailing commas; braces inside strings. Raises JSONParseError.
    """
    if not isinstance(text, str):
        raise JSONParseError(f"expected text, got {type(text).__name__}")
    effort = _Effort()
    for body in _bodies(text):
        ok, value = _search(body, effort)
        if ok:
            return value
    raise JSONParseError("no JSON object or array found in the text")


_TYPE_NAMES: dict[type, str] = {
    dict: "object",
    list: "array",
    str: "string",
    bool: "boolean",
    int: "integer",
    float: "number",
    type(None): "null",
}


def _json_type(value: Any) -> str:
    return _TYPE_NAMES.get(type(value), type(value).__name__)


def _is_type(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "null":
        return value is None
    return False


def _same_json(a: Any, b: Any) -> bool:
    """Equality that does not confuse true with 1 or false with 0."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_json(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same_json(a[k], b[k]) for k in a)
    return a == b


def _child(path: str, key: str) -> str:
    return f"{path}.{key}" if _IDENTIFIER.match(key) else f"{path}[{json.dumps(key)}]"


def _short(value: Any) -> str:
    rendered = json.dumps(value, default=str)
    return rendered if len(rendered) <= 60 else rendered[:57] + "..."


def validate(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Check `value` against a small subset of JSON Schema; return human-readable errors ([] = valid).

    Supported keywords: type (a name or a list of names: object, array, string, integer, number,
    boolean, null), properties, required, items, enum, minimum, maximum, minLength, maxItems.
    Unknown keywords are ignored. Extra object keys are allowed. bool is not an integer.
    Each error names the path, e.g. "$.flows[0].sink_line: expected integer, got string".
    """
    errors: list[str] = []
    if "type" in schema:
        wanted = schema["type"]
        names = [wanted] if isinstance(wanted, str) else list(wanted)
        if not any(_is_type(value, name) for name in names):
            return [f"{path}: expected {' or '.join(names)}, got {_json_type(value)}"]
    if "enum" in schema and not any(_same_json(value, option) for option in schema["enum"]):
        allowed = ", ".join(_short(option) for option in schema["enum"])
        errors.append(f"{path}: expected one of [{allowed}], got {_short(value)}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} is less than the minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} is greater than the maximum {schema['maximum']}")
    if isinstance(value, str) and "minLength" in schema and len(value) < schema["minLength"]:
        errors.append(f"{path}: string is shorter than {schema['minLength']} characters")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: {len(value)} items, more than the maximum {schema['maxItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(value):
                errors.extend(validate(item, item_schema, f"{path}[{i}]"))
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{_child(path, key)}: missing required property")
        for key, sub_schema in schema.get("properties", {}).items():
            if key in value and isinstance(sub_schema, dict):
                errors.extend(validate(value[key], sub_schema, _child(path, key)))
    return errors


def _feedback(user: str, problem: str, reply: str) -> str:
    """The user message for a retry: the original request, what went wrong and the bad reply."""
    if len(reply) > _FEEDBACK_REPLY_CHARS:
        reply = reply[:_FEEDBACK_REPLY_CHARS] + "\n...[truncated]"
    return (
        f"{user}\n\n"
        f"Your previous reply could not be used: {problem}\n"
        f"Previous reply:\n{reply}\n\n"
        "Reply again with only one JSON object that fixes these problems."
    )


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
    if schema.get("type") != "object":
        raise ValueError('ask_json needs a schema whose root has "type": "object"')
    attempts = 1 + max(0, retries)
    prompt = user
    last_error: Exception | None = None
    for _ in range(attempts):
        if budget is not None:
            budget.reserve()
        completion = model.complete(
            system, prompt, json_mode=True, max_tokens=max_tokens, temperature=0.0
        )
        if budget is not None:
            budget.charge(completion)
        try:
            value = extract_json(completion.text)
        except JSONParseError as exc:
            last_error = exc
            prompt = _feedback(user, "it did not contain valid JSON.", completion.text)
            continue
        errors = validate(value, schema)
        if not errors:
            return value
        shown = errors[:_FEEDBACK_MAX_ERRORS]
        if len(errors) > len(shown):
            shown.append(f"... and {len(errors) - len(shown)} more")
        last_error = ValueError("; ".join(shown))
        problem = "it did not match the required format:\n- " + "\n- ".join(shown)
        prompt = _feedback(user, problem, completion.text)
    raise LLMError(
        f"{getattr(model, 'name', 'model')} gave no usable JSON in {attempts} attempt(s): {last_error}"
    ) from last_error
