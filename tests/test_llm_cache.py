"""Tests for the on-disk reply cache. The inner model is scripted; no network."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from araxy.llm import ChatModel, Completion, LLMError, ScriptedModel
from araxy.llm_cache import CachedModel


def test_is_a_chat_model_with_the_inner_name(tmp_path: Path) -> None:
    cached = CachedModel(ScriptedModel(["a"]), tmp_path, "salt")
    assert isinstance(cached, ChatModel)
    assert cached.name == "scripted"


def test_a_hit_returns_the_stored_reply_without_calling_the_inner_model(tmp_path: Path) -> None:
    first = CachedModel(ScriptedModel(["the reply"]), tmp_path, "salt")
    reply = first.complete("s", "u", json_mode=True, max_tokens=50)
    inner = ScriptedModel([])
    second = CachedModel(inner, tmp_path, "salt")
    assert second.complete("s", "u", json_mode=True, max_tokens=50) == reply
    assert inner.calls == []
    assert (first.hits, first.misses, second.hits, second.misses) == (0, 1, 1, 0)


@pytest.mark.parametrize(
    ("system", "user", "json_mode", "max_tokens", "temperature"),
    [
        ("other", "u", False, 50, 0.0),
        ("s", "other", False, 50, 0.0),
        ("s", "u", True, 50, 0.0),
        ("s", "u", False, 51, 0.0),
        ("s", "u", False, 50, 0.5),
    ],
)
def test_any_change_to_the_call_is_a_miss(
    tmp_path: Path, system: str, user: str, json_mode: bool, max_tokens: int, temperature: float
) -> None:
    CachedModel(ScriptedModel(["first"]), tmp_path, "salt").complete("s", "u", max_tokens=50)
    inner = ScriptedModel(["second"])
    reply = CachedModel(inner, tmp_path, "salt").complete(
        system, user, json_mode=json_mode, max_tokens=max_tokens, temperature=temperature
    )
    assert reply.text == "second" and len(inner.calls) == 1


def test_salts_do_not_share_entries(tmp_path: Path) -> None:
    CachedModel(ScriptedModel(["for a"]), tmp_path, "model-a").complete("s", "u")
    inner = ScriptedModel(["for b"])
    assert CachedModel(inner, tmp_path, "model-b").complete("s", "u").text == "for b"
    assert CachedModel(ScriptedModel([]), tmp_path, "model-a").complete("s", "u").text == "for a"
    assert len(list(tmp_path.iterdir())) == 2


def test_the_salt_is_not_split_into_the_messages(tmp_path: Path) -> None:
    CachedModel(ScriptedModel(["one"]), tmp_path, "ab").complete("c", "u")
    inner = ScriptedModel(["two"])
    assert CachedModel(inner, tmp_path, "a").complete("bc", "u").text == "two"


def test_an_error_is_raised_and_never_stored(tmp_path: Path) -> None:
    cached = CachedModel(ScriptedModel([]), tmp_path, "salt")
    with pytest.raises(LLMError):
        cached.complete("s", "u")
    assert list(tmp_path.iterdir()) == []
    assert CachedModel(ScriptedModel(["later"]), tmp_path, "salt").complete("s", "u").text == "later"


def test_the_entry_holds_the_completion_fields(tmp_path: Path) -> None:
    class Fixed:
        name = "fixed"

        def complete(self, system: str, user: str, **kw: object) -> Completion:
            return Completion(text="t", prompt_tokens=3, completion_tokens=4, truncated=True)

    CachedModel(Fixed(), tmp_path, "salt").complete("s", "u")
    (entry,) = tmp_path.iterdir()
    assert json.loads(entry.read_text()) == {"text": "t", "prompt_tokens": 3, "completion_tokens": 4, "truncated": True}
    assert CachedModel(ScriptedModel([]), tmp_path, "salt").complete("s", "u") == Completion("t", 3, 4, True)


@pytest.mark.parametrize(
    "content",
    ["", "{not json", "[]", '{"text": "t"}', '{"text": 1, "prompt_tokens": 0, "completion_tokens": 0, "truncated": false}',
     '{"text": "t", "prompt_tokens": -1, "completion_tokens": 0, "truncated": false}'],
)
def test_an_unreadable_entry_is_a_miss_and_is_overwritten(tmp_path: Path, content: str) -> None:
    CachedModel(ScriptedModel(["old"]), tmp_path, "salt").complete("s", "u")
    (entry,) = tmp_path.iterdir()
    entry.write_text(content)
    cached = CachedModel(ScriptedModel(["fresh"]), tmp_path, "salt")
    assert cached.complete("s", "u").text == "fresh"
    assert cached.misses == 1
    assert json.loads(entry.read_text())["text"] == "fresh"


def test_concurrent_identical_calls_leave_one_valid_entry(tmp_path: Path) -> None:
    gate = threading.Barrier(16)

    def reply(system: str, user: str) -> str:
        return "same"

    inner = ScriptedModel(reply)
    cached = CachedModel(inner, tmp_path, "salt")
    replies: list[str] = []

    def call() -> None:
        gate.wait()
        replies.append(cached.complete("s", "u").text)

    threads = [threading.Thread(target=call) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert replies == ["same"] * 16
    assert cached.hits + cached.misses == 16 and cached.misses == len(inner.calls)
    (entry,) = tmp_path.iterdir()
    assert json.loads(entry.read_text())["text"] == "same"


def test_a_reply_that_cannot_be_stored_is_still_returned(tmp_path: Path) -> None:
    missing = tmp_path / "gone"
    assert CachedModel(ScriptedModel(["kept"]), missing, "salt").complete("s", "u").text == "kept"
