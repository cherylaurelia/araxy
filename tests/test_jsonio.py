"""Tests for araxy.jsonio: JSON extraction from messy model output, validation and ask_json."""
from __future__ import annotations

import time

import pytest

from araxy.jsonio import JSONParseError, ask_json, extract_json, validate
from araxy.llm import Completion, LLMError, ScriptedModel


class FakeBudgetExceeded(Exception):
    pass


class FakeBudget:
    """Stands in for araxy.budget.Budget: only reserve() and charge(completion)."""

    def __init__(self, max_calls: int | None = None) -> None:
        self.max_calls = max_calls
        self.reserved = 0
        self.charged: list[Completion] = []
        self.events: list[str] = []

    def reserve(self) -> None:
        if self.max_calls is not None and self.reserved >= self.max_calls:
            raise FakeBudgetExceeded("out of calls")
        self.reserved += 1
        self.events.append("reserve")

    def charge(self, completion: Completion) -> None:
        self.charged.append(completion)
        self.events.append("charge")


class RecordingModel:
    """Records the keyword arguments of every call."""

    name = "recording"

    def __init__(self, replies: list[str]) -> None:
        self.replies = list(replies)
        self.kwargs: list[dict[str, object]] = []

    def complete(self, system: str, user: str, *, json_mode: bool = False,
                 max_tokens: int = 2000, temperature: float = 0.0) -> Completion:
        self.kwargs.append({"json_mode": json_mode, "max_tokens": max_tokens, "temperature": temperature})
        return Completion(text=self.replies.pop(0), prompt_tokens=3, completion_tokens=5)


# ---------------------------------------------------------------- extract_json: normal cases


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"a": 1}', {"a": 1}),
        ("  [1, 2, 3]\n", [1, 2, 3]),
        ("42", 42),
        ('"just a string"', "just a string"),
        ("null", None),
        ("true", True),
        ('{"nested": {"list": [{"x": null}]}}', {"nested": {"list": [{"x": None}]}}),
        ('{"unicode": "caf\\u00e9 ☃"}', {"unicode": "café ☃"}),
    ],
)
def test_bare_values(text: str, expected: object) -> None:
    assert extract_json(text) == expected


def test_fenced_block() -> None:
    text = 'Here you go:\n```json\n{"ok": true}\n```\nHope that helps.'
    assert extract_json(text) == {"ok": True}


def test_fence_without_language_and_uppercase_tag() -> None:
    assert extract_json('```\n[1]\n```') == [1]
    assert extract_json('```JSON\n{"a": 2}\n```') == {"a": 2}


def test_fence_on_one_line() -> None:
    assert extract_json('```json {"a": 3}```') == {"a": 3}


def test_unterminated_fence_still_found() -> None:
    assert extract_json('```json\n{"a": 4}\n') == {"a": 4}


def test_fence_preferred_over_earlier_prose_object() -> None:
    text = 'An example is [1, 2].\n```json\n{"real": 1}\n```'
    assert extract_json(text) == {"real": 1}


def test_fenced_scalar() -> None:
    assert extract_json("```json\n7\n```") == 7


def test_fence_with_other_language_contains_json() -> None:
    assert extract_json('```python\n{"a": 1}\n```') == {"a": 1}


def test_prose_before_and_after() -> None:
    text = 'Sure! The answer is {"finding": "sqli", "line": 12} and nothing else.'
    assert extract_json(text) == {"finding": "sqli", "line": 12}


def test_array_in_prose() -> None:
    assert extract_json("The lines are [3, 4, 5].") == [3, 4, 5]


def test_think_preamble() -> None:
    text = '<think>Maybe {"draft": 1}? No.</think>\n{"final": 2}'
    assert extract_json(text) == {"final": 2}


def test_several_think_blocks_and_thinking_tag() -> None:
    text = '<think>a {"x":1}</think> <THINKING>b</THINKING>\n{"final": 3}'
    assert extract_json(text) == {"final": 3}


def test_stray_think_closer_without_opener() -> None:
    text = 'reasoning about {"draft": 0}\n</think>\n{"final": 4}'
    assert extract_json(text) == {"final": 4}


def test_think_tag_quoted_inside_answer_survives() -> None:
    text = '{"description": "the template emits <think> and </think> tags"}'
    assert extract_json(text) == {"description": "the template emits <think> and </think> tags"}


def test_unfinished_think_has_no_answer() -> None:
    with pytest.raises(JSONParseError):
        extract_json('<think>I will answer {"draft": 1} but then I ran out of tokens')


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"a": 1,}', {"a": 1}),
        ("[1, 2, 3, ]", [1, 2, 3]),
        ('{"a": [1, 2,\n], "b": {"c": 3,},\n}', {"a": [1, 2], "b": {"c": 3}}),
        ('Result: {"a": 1,} done', {"a": 1}),
        ('```json\n{"a": [1,],}\n```', {"a": [1]}),
    ],
)
def test_trailing_commas(text: str, expected: object) -> None:
    assert extract_json(text) == expected


def test_trailing_comma_repair_leaves_strings_alone() -> None:
    assert extract_json('{"code": "f(a, ]", "b": 1,}') == {"code": "f(a, ]", "b": 1}


def test_braces_inside_strings() -> None:
    text = 'Answer: {"snippet": "if (x) { return \\"}\\"; } [", "n": 1} trailing }'
    assert extract_json(text) == {"snippet": 'if (x) { return "}"; } [', "n": 1}


def test_several_candidates_first_that_parses() -> None:
    text = 'Format: {key: value}. Bad: {"a": }. Good: {"b": 2}. Also: {"c": 3}'
    assert extract_json(text) == {"b": 2}


def test_first_candidate_wins_even_if_it_needs_repair() -> None:
    assert extract_json('{"first": 1,} then {"second": 2}') == {"first": 1}


def test_inner_object_found_when_outer_is_broken() -> None:
    assert extract_json('{ broken {"inner": true} }') == {"inner": True}


def test_prose_with_leading_number_then_object() -> None:
    assert extract_json('3 findings: {"n": 3}') == {"n": 3}


def test_crlf_line_endings() -> None:
    assert extract_json('```json\r\n{"a": 1,\r\n}\r\n```') == {"a": 1}


# ---------------------------------------------------------------- extract_json: failures and hostile input


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \n\t ",
        "I could not find any vulnerabilities.",
        "{not: json}",
        '{"a": 1',
        "[[[",
        "}}}]]]",
        "```json\n```",
        "{'single': 'quotes'}",
    ],
)
def test_no_json_raises(text: str) -> None:
    with pytest.raises(JSONParseError):
        extract_json(text)


def test_error_is_value_error() -> None:
    assert issubclass(JSONParseError, ValueError)


def test_non_string_input_raises() -> None:
    with pytest.raises(JSONParseError):
        extract_json(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("text", ["NaN", '{"a": NaN}', '{"a": Infinity}', "[-Infinity]"])
def test_non_standard_constants_rejected(text: str) -> None:
    with pytest.raises(JSONParseError):
        extract_json(text)


def test_huge_integer_rejected_not_crash() -> None:
    with pytest.raises(JSONParseError):
        extract_json('{"a": ' + "9" * 10000 + "}")


def test_deep_nesting_does_not_crash() -> None:
    with pytest.raises(JSONParseError):
        extract_json("[" * 100_000)
    deep = "[" * 5000 + "]" * 5000
    try:
        result = extract_json(deep)
    except JSONParseError:
        return
    assert isinstance(result, list)


def test_deep_nesting_before_real_answer() -> None:
    assert extract_json("[" * 3000 + ' {"ok": 1}') == {"ok": 1}


@pytest.mark.parametrize(
    "text",
    [
        "{" * 50_000,
        "[" * 50_000,
        '{"' * 30_000,
        "{ , " * 30_000,
        '{"a": "' + "x" * 200_000,
        "```" * 20_000,
        "<think>" * 20_000,
        "</think>" * 20_000,
        "[1," * 30_000,
        '{"a":' * 30_000,
    ],
)
def test_hostile_input_is_fast(text: str) -> None:
    started = time.perf_counter()
    with pytest.raises(JSONParseError):
        extract_json(text)
    assert time.perf_counter() - started < 5.0


def test_deep_nesting_with_a_few_closers_is_fast() -> None:
    # The innermost brackets do form a value. Whether the search gets that far before its effort
    # limit depends on how deep the interpreter's decoder can nest, so only the time is fixed.
    started = time.perf_counter()
    try:
        value = extract_json("[" * 30_000 + "]" * 10)
    except JSONParseError:
        value = None
    assert time.perf_counter() - started < 5.0
    assert value is None or isinstance(value, list)


def test_large_valid_input() -> None:
    items = ", ".join(f'{{"i": {i}}}' for i in range(20_000))
    assert len(extract_json(f"prose [{items}] prose")) == 20_000


# ---------------------------------------------------------------- validate

SCHEMA = {
    "type": "object",
    "required": ["flows"],
    "properties": {
        "flows": {
            "type": "array",
            "maxItems": 3,
            "items": {
                "type": "object",
                "required": ["sink_line", "kind"],
                "properties": {
                    "sink_line": {"type": "integer", "minimum": 1},
                    "kind": {"type": "string", "enum": ["sqli", "xss"]},
                    "note": {"type": ["string", "null"], "minLength": 3},
                },
            },
        },
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
}


def test_valid_document() -> None:
    value = {"flows": [{"sink_line": 3, "kind": "sqli", "note": None}], "confidence": 0.5, "extra": 1}
    assert validate(value, SCHEMA) == []


def test_example_error_format() -> None:
    value = {"flows": [{"sink_line": "12", "kind": "xss"}]}
    assert validate(value, SCHEMA) == ["$.flows[0].sink_line: expected integer, got string"]


def test_missing_required() -> None:
    errors = validate({"flows": [{"kind": "xss"}]}, SCHEMA)
    assert errors == ["$.flows[0].sink_line: missing required property"]
    assert validate({}, SCHEMA) == ["$.flows: missing required property"]


def test_root_type_mismatch() -> None:
    assert validate([1], SCHEMA) == ["$: expected object, got array"]
    assert validate(None, {"type": "object"}) == ["$: expected object, got null"]


@pytest.mark.parametrize(
    ("value", "type_name", "ok"),
    [
        (1, "integer", True),
        (True, "integer", False),
        (False, "number", False),
        (1.5, "integer", False),
        (1.0, "integer", False),
        (1, "number", True),
        (1.5, "number", True),
        (True, "boolean", True),
        (0, "boolean", False),
        ("x", "string", True),
        (None, "null", True),
        ("", "null", False),
        ([], "array", True),
        ({}, "object", True),
        ({}, "array", False),
        (1, "no-such-type", False),
    ],
)
def test_types(value: object, type_name: str, ok: bool) -> None:
    assert (validate(value, {"type": type_name}) == []) is ok


def test_type_list() -> None:
    schema = {"type": ["string", "null"]}
    assert validate("a", schema) == []
    assert validate(None, schema) == []
    assert validate(1, schema) == ["$: expected string or null, got integer"]


def test_enum_is_type_aware() -> None:
    assert validate(1, {"enum": [True]}) != []
    assert validate(True, {"enum": [1]}) != []
    assert validate(0, {"enum": [False, None]}) != []
    assert validate(True, {"enum": [True]}) == []
    assert validate(2, {"enum": [1, 2.0]}) == []
    assert validate([1, True], {"enum": [[1, True]]}) == []
    assert validate([1, 1], {"enum": [[1, True]]}) != []
    assert validate({"a": 1}, {"enum": [{"a": 1}]}) == []
    errors = validate("rce", {"enum": ["sqli", "xss"]})
    assert errors == ['$: expected one of ["sqli", "xss"], got "rce"']


def test_minimum_maximum() -> None:
    assert validate(0, {"minimum": 1}) == ["$: 0 is less than the minimum 1"]
    assert validate(1, {"minimum": 1, "maximum": 1}) == []
    assert validate(1.5, {"maximum": 1}) == ["$: 1.5 is greater than the maximum 1"]
    assert validate(True, {"minimum": 5}) == []  # keyword only applies to numbers
    assert validate("a", {"minimum": 5}) == []


def test_min_length_and_max_items() -> None:
    assert validate("ab", {"minLength": 3}) == ["$: string is shorter than 3 characters"]
    assert validate("abc", {"minLength": 3}) == []
    assert validate([1, 2, 3, 4], {"maxItems": 3}) == ["$: 4 items, more than the maximum 3"]
    assert validate([], {"maxItems": 0}) == []


def test_several_errors_reported() -> None:
    value = {"flows": [{"sink_line": 0, "kind": "rce"}] * 4, "confidence": 2}
    errors = validate(value, SCHEMA)
    assert "$.flows: 4 items, more than the maximum 3" in errors
    assert "$.flows[3].sink_line: 0 is less than the minimum 1" in errors
    assert "$.confidence: 2 is greater than the maximum 1" in errors
    assert len(errors) == 1 + 4 * 2 + 1


def test_unknown_keywords_ignored_and_extra_keys_allowed() -> None:
    schema = {"type": "object", "additionalProperties": False, "pattern": "x", "properties": {}}
    assert validate({"anything": 1}, schema) == []
    assert validate("x", {}) == []


def test_awkward_keys_in_path() -> None:
    schema = {"type": "object", "properties": {"a b": {"type": "integer"}, "0x": {"type": "integer"}}}
    errors = validate({"a b": "s", "0x": "s"}, schema)
    assert errors == ['$["a b"]: expected integer, got string', '$["0x"]: expected integer, got string']


def test_custom_root_path() -> None:
    assert validate("s", {"type": "integer"}, path="$.x") == ["$.x: expected integer, got string"]


def test_hostile_values_do_not_crash_validate() -> None:
    nested: list[object] = []
    for _ in range(5000):
        nested = [nested]
    assert validate(nested, {"type": "array", "maxItems": 5}) == []
    assert validate({"flows": "\x00" * 10}, SCHEMA) == ["$.flows: expected array, got string"]


# ---------------------------------------------------------------- ask_json

SIMPLE = {"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}


def test_ask_json_first_try() -> None:
    model = ScriptedModel(['```json\n{"n": 1}\n```'])
    assert ask_json(model, "sys", "user", SIMPLE) == {"n": 1}
    assert model.calls == [("sys", "user")]


def test_ask_json_call_arguments() -> None:
    model = RecordingModel(['{"n": 1}'])
    ask_json(model, "s", "u", SIMPLE, max_tokens=321)
    assert model.kwargs == [{"json_mode": True, "max_tokens": 321, "temperature": 0.0}]


def test_ask_json_retries_after_unparseable_reply() -> None:
    model = ScriptedModel(["I refuse to answer in JSON.", '{"n": 2}'])
    assert ask_json(model, "sys", "find bugs", SIMPLE) == {"n": 2}
    retry_prompt = model.calls[1][1]
    assert retry_prompt.startswith("find bugs")
    assert "did not contain valid JSON" in retry_prompt
    assert "I refuse to answer in JSON." in retry_prompt


def test_ask_json_retries_after_invalid_reply() -> None:
    model = ScriptedModel(['{"n": "three"}', '{"n": 3}'])
    assert ask_json(model, "sys", "u", SIMPLE) == {"n": 3}
    retry_prompt = model.calls[1][1]
    assert "$.n: expected integer, got string" in retry_prompt
    assert '{"n": "three"}' in retry_prompt


def test_ask_json_feedback_does_not_accumulate() -> None:
    model = ScriptedModel(["bad one", "bad two", '{"n": 1}'])
    ask_json(model, "s", "u", SIMPLE)
    third = model.calls[2][1]
    assert "bad two" in third and "bad one" not in third


def test_ask_json_array_reply_is_invalid() -> None:
    model = ScriptedModel(["[1, 2]", '{"n": 5}'])
    assert ask_json(model, "s", "u", SIMPLE) == {"n": 5}
    assert "$: expected object, got array" in model.calls[1][1]


def test_ask_json_truncates_bad_reply() -> None:
    bad = "x" * 10_000
    model = ScriptedModel([bad, '{"n": 1}'])
    ask_json(model, "s", "u", SIMPLE)
    retry_prompt = model.calls[1][1]
    assert len(retry_prompt) < 3000
    assert "truncated" in retry_prompt


def test_ask_json_limits_listed_errors() -> None:
    schema = {"type": "object", "properties": {"xs": {"type": "array", "items": {"type": "integer"}}}}
    model = ScriptedModel(['{"xs": [' + ", ".join(['"s"'] * 50) + "]}", '{"xs": [1]}'])
    ask_json(model, "s", "u", schema)
    retry_prompt = model.calls[1][1]
    assert "and 40 more" in retry_prompt
    assert "$.xs[10]" not in retry_prompt


def test_ask_json_gives_up_with_chained_llm_error() -> None:
    model = ScriptedModel(["nope", "still nope", '{"n": "x"}'])
    with pytest.raises(LLMError) as info:
        ask_json(model, "s", "u", SIMPLE, retries=2)
    assert len(model.calls) == 3
    assert info.value.__cause__ is not None
    assert "3 attempt" in str(info.value)


def test_ask_json_zero_and_negative_retries() -> None:
    model = ScriptedModel(["nope", '{"n": 1}'])
    with pytest.raises(LLMError):
        ask_json(model, "s", "u", SIMPLE, retries=0)
    assert len(model.calls) == 1
    model = ScriptedModel(["nope", '{"n": 1}'])
    with pytest.raises(LLMError):
        ask_json(model, "s", "u", SIMPLE, retries=-5)
    assert len(model.calls) == 1


def test_ask_json_model_error_propagates() -> None:
    model = ScriptedModel([])
    with pytest.raises(LLMError):
        ask_json(model, "s", "u", SIMPLE)


def test_ask_json_budget_reserve_and_charge_each_call() -> None:
    budget = FakeBudget()
    model = ScriptedModel(["bad", '{"n": 1}'])
    ask_json(model, "s", "u", SIMPLE, budget=budget)  # type: ignore[arg-type]
    assert budget.events == ["reserve", "charge", "reserve", "charge"]
    assert [c.text for c in budget.charged] == ["bad", '{"n": 1}']


def test_ask_json_budget_exceeded_propagates_before_call() -> None:
    budget = FakeBudget(max_calls=1)
    model = ScriptedModel(["bad", '{"n": 1}'])
    with pytest.raises(FakeBudgetExceeded):
        ask_json(model, "s", "u", SIMPLE, budget=budget)  # type: ignore[arg-type]
    assert len(model.calls) == 1
    assert budget.events == ["reserve", "charge"]


def test_ask_json_budget_exhausted_up_front() -> None:
    budget = FakeBudget(max_calls=0)
    model = ScriptedModel(['{"n": 1}'])
    with pytest.raises(FakeBudgetExceeded):
        ask_json(model, "s", "u", SIMPLE, budget=budget)  # type: ignore[arg-type]
    assert model.calls == []


@pytest.mark.parametrize("schema", [{"type": "array"}, {}, {"type": ["object", "null"]}])
def test_ask_json_requires_object_root(schema: dict[str, object]) -> None:
    model = ScriptedModel(['{"n": 1}'])
    with pytest.raises(ValueError):
        ask_json(model, "s", "u", schema)
    assert model.calls == []


def test_ask_json_handles_messy_but_valid_reply() -> None:
    reply = '<think>The sink is {"n": 0}?</think>\nHere:\n```json\n{"n": 9,}\n```'
    assert ask_json(ScriptedModel([reply]), "s", "u", SIMPLE) == {"n": 9}


def test_answer_found_after_much_bracketed_prose() -> None:
    prose = "Consider {x} and [y, z) and {'a': 1}. " * 500
    assert extract_json(prose + '{"answer": 1,}') == {"answer": 1}


def test_trailing_comma_locator_handles_both_decoder_styles() -> None:
    from araxy.jsonio import _trailing_comma

    assert _trailing_comma('{"a": 1, }', 7) == 7  # Python 3.13+: points at the comma
    assert _trailing_comma('{"a": 1, }', 9) == 7  # earlier: points at the bracket
    assert _trailing_comma("[1, 2]", 2) is None
    assert _trailing_comma("[1 ]", 3) is None
    assert _trailing_comma("[1,", 3) is None
    assert _trailing_comma("", 0) is None


def test_many_trailing_commas_in_a_realistic_reply() -> None:
    items = "".join(f'{{"line": {i}, "kind": "xss",}},\n' for i in range(500))
    result = extract_json('{"flows": [\n' + items + "],}")
    assert [flow["line"] for flow in result["flows"]] == list(range(500))


def test_pathological_trailing_commas_stay_bounded() -> None:
    text = "[" + "[1,]," * 20_000 + "]"
    started = time.perf_counter()
    try:
        result = extract_json(text)
    except JSONParseError:
        result = None
    assert result in (None, [1], [[1]] * 20_000)
    assert time.perf_counter() - started < 5.0
