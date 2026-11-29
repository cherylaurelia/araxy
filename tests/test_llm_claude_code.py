"""Tests for ClaudeCodeModel against a fake `claude` executable; the real one is never run."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from araxy.llm import ChatModel, LLMError
from araxy.llm_claude_code import ClaudeCodeModel
from conftest import FakeClaude, claude_json


def model(**kwargs: Any) -> ClaudeCodeModel:
    return ClaudeCodeModel("claude-mythos-5-2", sleep=lambda _: None, **kwargs)


def test_a_reply_comes_back_as_a_completion(fake_claude: FakeClaude) -> None:
    fake_claude.reply(claude_json('{"ok": true}'))
    completion = model().complete("be terse", "the code", json_mode=True, max_tokens=50)
    assert completion.text == '{"ok": true}' and not completion.truncated
    assert isinstance(model(), ChatModel)


def test_prompt_tokens_add_input_and_both_cache_counts(fake_claude: FakeClaude) -> None:
    fake_claude.reply(claude_json(input_tokens=10, cache_creation_input_tokens=200, cache_read_input_tokens=3000, output_tokens=42))
    completion = model().complete("s", "u")
    assert (completion.prompt_tokens, completion.completion_tokens) == (3210, 42)


def test_the_call_carries_only_the_given_prompts_with_minimal_context(fake_claude: FakeClaude, tmp_path: Path) -> None:
    model(effort="low").complete("SYSTEM PROMPT", "USER PROMPT")
    (call,) = fake_claude.calls
    argv = call["argv"]
    assert argv[0] == "-p" and "--bare" not in argv
    assert argv[argv.index("--model") + 1] == "claude-mythos-5-2"
    assert argv[argv.index("--system-prompt") + 1] == "SYSTEM PROMPT"
    assert argv[argv.index("--tools") + 1] == "" and argv[argv.index("--setting-sources") + 1] == ""
    assert argv[argv.index("--output-format") + 1] == "json"
    assert argv[argv.index("--effort") + 1] == "low"
    assert {"--strict-mcp-config", "--disable-slash-commands", "--exclude-dynamic-system-prompt-sections",
            "--no-session-persistence"} <= set(argv)
    assert "USER PROMPT" not in argv and call["stdin"] == "USER PROMPT"
    assert call["auto_memory_off"] == "1" and call["cwd_entries"] == []
    assert not Path(call["cwd"]).exists()


def test_no_effort_flag_without_an_effort(fake_claude: FakeClaude) -> None:
    model().complete("s", "u")
    assert "--effort" not in fake_claude.calls[0]["argv"]


def test_is_error_raises(fake_claude: FakeClaude) -> None:
    fake_claude.reply((claude_json("Invalid model name", is_error=True), 1, ""))
    with pytest.raises(LLMError, match="Invalid model name"):
        model().complete("s", "u")
    assert len(fake_claude.calls) == 1


def test_output_that_is_not_json_raises(fake_claude: FakeClaude) -> None:
    fake_claude.reply(("Not logged in", 1, "please run /login"))
    with pytest.raises(LLMError, match="not JSON"):
        model().complete("s", "u")


def test_a_non_zero_exit_raises_even_with_a_result(fake_claude: FakeClaude) -> None:
    fake_claude.reply((claude_json("half an answer"), 1, ""))
    with pytest.raises(LLMError):
        model().complete("s", "u")


def test_a_rate_limit_is_retried_then_succeeds(fake_claude: FakeClaude) -> None:
    fake_claude.reply((claude_json("API Error: 429 rate limit exceeded", is_error=True), 1, ""),
                      ("", 1, "Overloaded"), claude_json("fine"))
    assert model().complete("s", "u").text == "fine"
    assert len(fake_claude.calls) == 3


def test_a_rate_limit_that_persists_raises_after_the_retries(fake_claude: FakeClaude) -> None:
    fake_claude.reply((claude_json("rate limit", is_error=True), 1, ""))
    with pytest.raises(LLMError, match="rate limit"):
        model(max_retries=2).complete("s", "u")
    assert len(fake_claude.calls) == 3


def test_a_missing_executable_raises(fake_claude: FakeClaude) -> None:
    with pytest.raises(LLMError, match="not found"):
        model(executable="no-such-claude-binary").complete("s", "u")


def test_settings_name_the_provider_model_and_effort() -> None:
    assert model(effort="high").settings == {"provider": "claude-code", "model": "claude-mythos-5-2", "effort": "high"}


def test_an_unknown_effort_is_refused() -> None:
    with pytest.raises(LLMError, match="ARAXY_CLAUDE_EFFORT"):
        ClaudeCodeModel.from_env({"ARAXY_MODEL": "m", "ARAXY_CLAUDE_EFFORT": "extreme"})
    with pytest.raises(LLMError, match="ARAXY_MODEL"):
        ClaudeCodeModel.from_env({})
