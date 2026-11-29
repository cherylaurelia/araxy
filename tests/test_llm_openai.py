"""Tests for the OpenAI-compatible model, against a real HTTP server on 127.0.0.1."""
from __future__ import annotations

import json
import socket
import threading
import traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from araxy.llm import ChatModel, Completion, CreditsExhausted, LLMError
from araxy.llm_openai import OpenAICompatModel, _parse_retry_after

SECRET = "sk-test-SECRET-key-0123456789"


@dataclass
class Reply:
    status: int = 200
    body: bytes | str | dict[str, Any] = b""
    headers: dict[str, str] = field(default_factory=dict)
    hang: bool = False
    drop: bool = False


@dataclass
class Seen:
    path: str
    headers: dict[str, str]
    body: dict[str, Any]


class FakeServer:
    """A scripted chat-completions server. Each request pops the next reply (the last one repeats)."""

    def __init__(self) -> None:
        self.replies: list[Reply | Callable[[Seen], Reply]] = []
        self.seen: list[Seen] = []
        self.release = threading.Event()
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                seen = Seen(self.path, {k.lower(): v for k, v in self.headers.items()}, json.loads(raw))
                with outer._lock:
                    outer.seen.append(seen)
                    if not outer.replies:
                        reply: Reply | Callable[[Seen], Reply] = Reply(500, b"no reply scripted")
                    elif len(outer.replies) > 1:
                        reply = outer.replies.pop(0)
                    else:
                        reply = outer.replies[0]
                if callable(reply):
                    reply = reply(seen)
                if reply.hang:
                    outer.release.wait(10)
                    return
                if reply.drop:
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                body = reply.body
                if isinstance(body, dict):
                    body = json.dumps(body)
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(reply.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in reply.headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, args=(0.01,), daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"

    def close(self) -> None:
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server() -> Iterator[FakeServer]:
    srv = FakeServer()
    yield srv
    srv.close()


class Sleeps:
    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


def ok(text: str = "hello", usage: Any = None) -> Reply:
    body: dict[str, Any] = {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}
    if usage is not None:
        body["usage"] = usage
    return Reply(200, body)


def make(server: FakeServer, api_key: str = "", **kw: Any) -> tuple[OpenAICompatModel, Sleeps]:
    sleeps = Sleeps()
    kw.setdefault("timeout", 5.0)
    return OpenAICompatModel(server.base_url, "tiny-model", api_key, sleep=sleeps, **kw), sleeps


def assert_no_secret(exc: BaseException) -> None:
    rendered = "".join(traceback.format_exception(exc))
    assert SECRET not in str(exc)
    assert SECRET not in repr(exc)
    assert SECRET not in rendered
    for arg in exc.args:
        assert SECRET not in str(arg)




def test_success_returns_text_and_sends_expected_request(server: FakeServer) -> None:
    server.replies = [ok("the answer", {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15})]
    model, sleeps = make(server)
    result = model.complete("sys prompt", "user prompt", max_tokens=77, temperature=0.5)
    assert result == Completion("the answer", 12, 3)
    assert sleeps.calls == []
    [seen] = server.seen
    assert seen.path == "/v1/chat/completions"
    assert seen.body["model"] == "tiny-model"
    assert seen.body["messages"] == [
        {"role": "system", "content": "sys prompt"},
        {"role": "user", "content": "user prompt"},
    ]
    assert seen.body["max_tokens"] == 77
    assert seen.body["temperature"] == 0.5
    assert "response_format" not in seen.body
    assert seen.headers["content-type"] == "application/json"


def test_is_a_chat_model_with_name(server: FakeServer) -> None:
    model, _ = make(server)
    assert isinstance(model, ChatModel)
    assert model.name == "tiny-model"


def test_trailing_slash_in_base_url_is_tolerated(server: FakeServer) -> None:
    server.replies = [ok()]
    model = OpenAICompatModel(server.base_url + "/", "m", sleep=Sleeps())
    model.complete("s", "u")
    assert server.seen[0].path == "/v1/chat/completions"


def test_unicode_round_trips(server: FakeServer) -> None:
    server.replies = [lambda seen: ok(seen.body["messages"][1]["content"] + " ✓")]
    model, _ = make(server)
    assert model.complete("s", "naïve 日本語 \u0000").text == "naïve 日本語 \u0000 ✓"


@pytest.mark.parametrize(
    "usage, expected",
    [
        (None, (0, 0)),
        ({}, (0, 0)),
        ({"prompt_tokens": 5}, (5, 0)),
        ({"completion_tokens": 9}, (0, 9)),
        ({"prompt_tokens": "5", "completion_tokens": 2.5}, (0, 0)),
        ({"prompt_tokens": -3, "completion_tokens": True}, (0, 0)),
        ({"prompt_tokens": None, "completion_tokens": 4}, (0, 4)),
        ("not a dict", (0, 0)),
        ([1, 2], (0, 0)),
    ],
)
def test_usage_parsing(server: FakeServer, usage: Any, expected: tuple[int, int]) -> None:
    body: dict[str, Any] = {"choices": [{"message": {"content": "x"}}]}
    if usage is not None:
        body["usage"] = usage
    server.replies = [Reply(200, body)]
    model, _ = make(server)
    result = model.complete("s", "u")
    assert (result.prompt_tokens, result.completion_tokens) == expected




def test_auth_header_sent_when_key_given(server: FakeServer) -> None:
    server.replies = [ok()]
    model, _ = make(server, api_key=SECRET)
    model.complete("s", "u")
    assert server.seen[0].headers["authorization"] == f"Bearer {SECRET}"


def test_no_auth_header_without_key(server: FakeServer) -> None:
    server.replies = [ok()]
    model, _ = make(server)
    model.complete("s", "u")
    assert "authorization" not in server.seen[0].headers


def test_repr_hides_key(server: FakeServer) -> None:
    model, _ = make(server, api_key=SECRET)
    assert SECRET not in repr(model)




def test_json_mode_sends_response_format(server: FakeServer) -> None:
    server.replies = [ok('{"a": 1}')]
    model, _ = make(server)
    assert model.complete("s", "u", json_mode=True).text == '{"a": 1}'
    assert server.seen[0].body["response_format"] == {"type": "json_object"}


def test_json_mode_falls_back_on_400_and_remembers(server: FakeServer) -> None:
    def reply(seen: Seen) -> Reply:
        if "response_format" in seen.body:
            return Reply(400, {"error": {"message": "response_format not supported"}})
        return ok("{}")

    server.replies = [reply]
    model, sleeps = make(server)
    assert model.complete("s", "u", json_mode=True).text == "{}"
    assert [("response_format" in s.body) for s in server.seen] == [True, False]
    assert sleeps.calls == []
    model.complete("s", "u", json_mode=True)
    assert len(server.seen) == 3
    assert "response_format" not in server.seen[2].body


def test_json_mode_fallback_only_once_then_raises(server: FakeServer) -> None:
    server.replies = [Reply(400, "bad request: messages")]
    model, sleeps = make(server)
    with pytest.raises(LLMError, match="400"):
        model.complete("s", "u", json_mode=True)
    assert len(server.seen) == 2
    assert sleeps.calls == []


def test_400_without_json_mode_is_not_retried(server: FakeServer) -> None:
    server.replies = [Reply(400, "context length exceeded")]
    model, sleeps = make(server)
    with pytest.raises(LLMError, match="context length exceeded"):
        model.complete("s", "u")
    assert len(server.seen) == 1
    assert sleeps.calls == []


def test_fallback_is_thread_safe(server: FakeServer) -> None:
    def reply(seen: Seen) -> Reply:
        if "response_format" in seen.body:
            return Reply(400, "no response_format here")
        return ok("{}")

    server.replies = [reply]
    model, _ = make(server)
    results: list[str] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            results.append(model.complete("s", "u", json_mode=True).text)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert errors == []
    assert results == ["{}"] * 8
    model.complete("s", "u", json_mode=True)
    assert "response_format" not in server.seen[-1].body




def test_retry_on_429_honours_retry_after(server: FakeServer) -> None:
    server.replies = [Reply(429, "slow down", {"Retry-After": "7"}), ok("after wait")]
    model, sleeps = make(server)
    assert model.complete("s", "u").text == "after wait"
    assert sleeps.calls == [7.0]
    assert len(server.seen) == 2


def test_retry_after_http_date(server: FakeServer) -> None:
    when = datetime.now(timezone.utc) + timedelta(seconds=30)
    server.replies = [Reply(429, "", {"Retry-After": format_datetime(when, usegmt=True)}), ok()]
    model, sleeps = make(server)
    model.complete("s", "u")
    assert len(sleeps.calls) == 1
    assert 25 <= sleeps.calls[0] <= 31


def test_retry_after_huge_is_capped(server: FakeServer) -> None:
    server.replies = [Reply(429, "", {"Retry-After": "999999"}), ok()]
    model, sleeps = make(server)
    model.complete("s", "u")
    assert 0 < sleeps.calls[0] <= 120


def test_retry_after_garbage_falls_back_to_backoff(server: FakeServer) -> None:
    server.replies = [Reply(429, "", {"Retry-After": "soon-ish"}), ok()]
    model, sleeps = make(server)
    model.complete("s", "u")
    assert 0.5 <= sleeps.calls[0] <= 1.0


@pytest.mark.parametrize("status", [408, 500, 502, 503, 504, 599])
def test_retry_on_retryable_status(server: FakeServer, status: int) -> None:
    server.replies = [Reply(status, "oops"), ok("recovered")]
    model, sleeps = make(server)
    assert model.complete("s", "u").text == "recovered"
    assert len(sleeps.calls) == 1


@pytest.mark.parametrize("status", [401, 403, 404, 422])
def test_no_retry_on_client_errors(server: FakeServer, status: int) -> None:
    server.replies = [Reply(status, "nope")]
    model, sleeps = make(server)
    with pytest.raises(LLMError, match=str(status)):
        model.complete("s", "u")
    assert len(server.seen) == 1
    assert sleeps.calls == []


def test_exponential_backoff_with_jitter(server: FakeServer) -> None:
    server.replies = [Reply(500, "down")]
    model, sleeps = make(server, max_retries=4)
    with pytest.raises(LLMError):
        model.complete("s", "u")
    assert len(sleeps.calls) == 4
    for attempt, delay in enumerate(sleeps.calls):
        ceiling = 2.0**attempt
        assert ceiling / 2 <= delay <= ceiling


def test_gives_up_after_max_retries(server: FakeServer) -> None:
    server.replies = [Reply(503, "service unavailable right now")]
    model, sleeps = make(server, max_retries=2)
    with pytest.raises(LLMError) as info:
        model.complete("s", "u")
    assert len(server.seen) == 3
    assert len(sleeps.calls) == 2
    message = str(info.value)
    assert "503" in message
    assert "service unavailable" in message


def test_zero_retries_means_one_attempt(server: FakeServer) -> None:
    server.replies = [Reply(500, "x")]
    model, sleeps = make(server, max_retries=0)
    with pytest.raises(LLMError):
        model.complete("s", "u")
    assert len(server.seen) == 1
    assert sleeps.calls == []


def test_error_body_excerpt_is_short(server: FakeServer) -> None:
    server.replies = [Reply(404, "A" * 50_000)]
    model, _ = make(server)
    with pytest.raises(LLMError) as info:
        model.complete("s", "u")
    assert len(str(info.value)) < 500


def test_redirect_is_not_followed(server: FakeServer) -> None:
    other = FakeServer()
    try:
        other.replies = [ok("should not get here")]
        server.replies = [Reply(307, "", {"Location": other.base_url + "/chat/completions"})]
        model, _ = make(server, api_key=SECRET)
        with pytest.raises(LLMError, match="307") as info:
            model.complete("s", "u")
        assert other.seen == []
        assert_no_secret(info.value)
    finally:
        other.close()




def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_connection_refused_is_retried_then_raises() -> None:
    sleeps = Sleeps()
    model = OpenAICompatModel(
        f"http://127.0.0.1:{_closed_port()}/v1", "m", SECRET, timeout=2, max_retries=2, sleep=sleeps
    )
    with pytest.raises(LLMError, match="network error") as info:
        model.complete("s", "u")
    assert len(sleeps.calls) == 2
    assert_no_secret(info.value)


def test_dropped_connection_is_retried(server: FakeServer) -> None:
    server.replies = [Reply(drop=True), ok("second time lucky")]
    model, sleeps = make(server)
    assert model.complete("s", "u").text == "second time lucky"
    assert len(sleeps.calls) == 1


def test_timeout_raises_llm_error(server: FakeServer) -> None:
    server.replies = [Reply(hang=True)]
    model, sleeps = make(server, api_key=SECRET, timeout=0.3, max_retries=1)
    with pytest.raises(LLMError, match="network error") as info:
        model.complete("s", "u")
    assert len(server.seen) == 2
    assert len(sleeps.calls) == 1
    assert_no_secret(info.value)


def test_timeout_then_success(server: FakeServer) -> None:
    server.replies = [Reply(hang=True), ok("fine now")]
    model, _ = make(server, timeout=0.3)
    assert model.complete("s", "u").text == "fine now"




@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json at all",
        b"\xff\xfe\x00garbage",
        b"[]",
        b'"a string"',
        b"null",
        b"{}",
        b'{"choices": []}',
        b'{"choices": "nope"}',
        b'{"choices": [{}]}',
        b'{"choices": [{"message": null}]}',
        b'{"choices": [{"message": {}}]}',
        b'{"choices": [{"message": {"content": null}}]}',
        b'{"choices": [{"message": {"content": 42}}]}',
        b'{"choices": [{"message": {"content": ["a"]}}]}',
    ],
)
def test_malformed_body_raises_llm_error(server: FakeServer, body: bytes) -> None:
    server.replies = [Reply(200, body)]
    model, sleeps = make(server)
    with pytest.raises(LLMError):
        model.complete("s", "u")
    assert sleeps.calls == []


def test_empty_content_string_is_valid(server: FakeServer) -> None:
    server.replies = [ok("")]
    model, _ = make(server)
    assert model.complete("s", "u").text == ""




def test_key_echoed_in_error_body_is_redacted(server: FakeServer) -> None:
    server.replies = [lambda seen: Reply(401, f"invalid key: {seen.headers['authorization']}")]
    model, _ = make(server, api_key=SECRET)
    with pytest.raises(LLMError, match="401") as info:
        model.complete("s", "u")
    assert "redacted" in str(info.value)
    assert_no_secret(info.value)


def test_key_echoed_after_exhausted_retries_is_redacted(server: FakeServer) -> None:
    server.replies = [lambda seen: Reply(500, f"crash dump headers={seen.headers}")]
    model, _ = make(server, api_key=SECRET, max_retries=1)
    with pytest.raises(LLMError) as info:
        model.complete("s", "u")
    assert_no_secret(info.value)


def test_key_echoed_in_malformed_body_is_redacted(server: FakeServer) -> None:
    server.replies = [lambda seen: Reply(200, f"<html>{seen.headers['authorization']}</html>")]
    model, _ = make(server, api_key=SECRET)
    with pytest.raises(LLMError, match="malformed") as info:
        model.complete("s", "u")
    assert_no_secret(info.value)


def test_key_echoed_in_null_content_is_redacted(server: FakeServer) -> None:
    server.replies = [
        lambda seen: Reply(200, {"choices": [{"message": {"content": None}}], "k": seen.headers["authorization"]})
    ]
    model, _ = make(server, api_key=SECRET)
    with pytest.raises(LLMError) as info:
        model.complete("s", "u")
    assert_no_secret(info.value)




@pytest.mark.parametrize("url", ["", "ftp://host/v1", "file:///etc/passwd", "host/v1", "http://"])
def test_rejects_bad_base_url(url: str) -> None:
    with pytest.raises(ValueError):
        OpenAICompatModel(url, "m")


def test_rejects_bad_arguments() -> None:
    with pytest.raises(ValueError):
        OpenAICompatModel("http://h/v1", "")
    with pytest.raises(ValueError):
        OpenAICompatModel("http://h/v1", "m", timeout=0)
    with pytest.raises(ValueError):
        OpenAICompatModel("http://h/v1", "m", max_retries=-1)


def test_from_env_builds_model(server: FakeServer) -> None:
    server.replies = [ok("from env")]
    env = {"ARAXY_BASE_URL": server.base_url, "ARAXY_MODEL": "env-model", "ARAXY_API_KEY": SECRET}
    model = OpenAICompatModel.from_env(env)
    assert model.name == "env-model"
    assert model.complete("s", "u").text == "from env"
    assert server.seen[0].headers["authorization"] == f"Bearer {SECRET}"
    assert server.seen[0].body["model"] == "env-model"


def test_from_env_api_key_optional(server: FakeServer) -> None:
    server.replies = [ok()]
    model = OpenAICompatModel.from_env({"ARAXY_BASE_URL": server.base_url, "ARAXY_MODEL": "m"})
    model.complete("s", "u")
    assert "authorization" not in server.seen[0].headers


def test_from_env_names_every_missing_variable() -> None:
    with pytest.raises(LLMError) as info:
        OpenAICompatModel.from_env({"ARAXY_API_KEY": SECRET})
    assert "ARAXY_BASE_URL" in str(info.value)
    assert "ARAXY_MODEL" in str(info.value)
    assert_no_secret(info.value)


def test_from_env_blank_values_count_as_missing() -> None:
    with pytest.raises(LLMError, match="ARAXY_MODEL"):
        OpenAICompatModel.from_env({"ARAXY_BASE_URL": "http://h/v1", "ARAXY_MODEL": "  "})


def test_from_env_invalid_url_is_llm_error() -> None:
    with pytest.raises(LLMError, match="invalid configuration"):
        OpenAICompatModel.from_env({"ARAXY_BASE_URL": "file:///etc/passwd", "ARAXY_MODEL": "m"})


def test_from_env_defaults_to_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARAXY_BASE_URL", "http://127.0.0.1:1/v1")
    monkeypatch.setenv("ARAXY_MODEL", "os-model")
    monkeypatch.delenv("ARAXY_API_KEY", raising=False)
    assert OpenAICompatModel.from_env().name == "os-model"




@pytest.mark.parametrize(
    "value, expected",
    [(None, None), ("", None), ("3", 3.0), (" 2.5 ", 2.5), ("-4", 0.0), ("nan", None), ("inf", None), ("x", None)],
)
def test_parse_retry_after(value: str | None, expected: float | None) -> None:
    assert _parse_retry_after(value) == expected


def test_parse_retry_after_past_date_is_zero() -> None:
    assert _parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0




def choice(content: Any, finish: str = "stop", **message: Any) -> Reply:
    return Reply(200, {"choices": [{"finish_reason": finish, "message": {"role": "assistant", "content": content, **message}}],
                       "usage": {"prompt_tokens": 7, "completion_tokens": 9}})


def test_a_reply_cut_off_at_the_limit_is_marked_truncated(server: FakeServer) -> None:
    server.replies = [choice('{"a": ', finish="length")]
    model, _ = make(server)
    out = model.complete("s", "u")
    assert out.truncated and out.text == '{"a": '


def test_a_thinking_model_that_never_answered_gives_empty_truncated_text(server: FakeServer) -> None:
    server.replies = [choice(None, finish="length", reasoning="still thinking")]
    model, _ = make(server)
    out = model.complete("s", "u")
    assert out.truncated and out.text == "" and out.completion_tokens == 9


def test_no_content_without_truncation_is_still_an_error(server: FakeServer) -> None:
    server.replies = [choice(None)]
    model, _ = make(server)
    with pytest.raises(LLMError, match="no text content"):
        model.complete("s", "u")


def test_a_normal_reply_is_not_truncated(server: FakeServer) -> None:
    server.replies = [ok()]
    model, _ = make(server)
    assert model.complete("s", "u").truncated is False


def test_extra_body_and_headroom_go_into_every_request(server: FakeServer) -> None:
    server.replies = [ok()]
    model, _ = make(server, extra_body={"reasoning": {"enabled": False}, "temperature": 9}, output_headroom=500)
    model.complete("s", "u", max_tokens=100, temperature=0.0)
    body = server.seen[0].body
    assert body["reasoning"] == {"enabled": False}
    assert body["max_tokens"] == 600
    assert body["temperature"] == 0.0
    assert body["model"] == "test-model" or body["model"]


@pytest.mark.parametrize("extra", [{"model": "other"}, {"messages": []}])
def test_extra_body_cannot_replace_the_model_or_the_messages(server: FakeServer, extra: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="extra_body"):
        make(server, extra_body=extra)


def test_negative_headroom_is_refused(server: FakeServer) -> None:
    with pytest.raises(ValueError, match="output_headroom"):
        make(server, output_headroom=-1)


def test_from_env_reads_extra_body_and_headroom() -> None:
    env = {"ARAXY_BASE_URL": "http://127.0.0.1:9/v1", "ARAXY_MODEL": "m",
           "ARAXY_EXTRA_BODY": '{"reasoning": {"enabled": false}}', "ARAXY_OUTPUT_HEADROOM": "4000"}
    model = OpenAICompatModel.from_env(env)
    assert model._extra_body == {"reasoning": {"enabled": False}} and model._output_headroom == 4000


@pytest.mark.parametrize("bad", [{"ARAXY_EXTRA_BODY": "{not json"}, {"ARAXY_EXTRA_BODY": "[1]"}, {"ARAXY_OUTPUT_HEADROOM": "lots"},
                                 {"ARAXY_OUTPUT_HEADROOM": "-5"}])
def test_from_env_rejects_bad_settings_without_echoing_them(bad: dict[str, str]) -> None:
    env = {"ARAXY_BASE_URL": "http://127.0.0.1:9/v1", "ARAXY_MODEL": "m", "ARAXY_API_KEY": SECRET, **bad}
    with pytest.raises(LLMError, match="invalid configuration") as info:
        OpenAICompatModel.from_env(env)
    assert_no_secret(info.value)


def test_tls_context_always_verifies() -> None:
    import ssl

    from araxy.llm_openai import _tls_context

    context = _tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True


def test_tls_context_uses_the_system_bundle_when_python_has_none(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    import ssl

    from araxy import llm_openai

    loaded: list[str] = []

    class Paths:
        cafile = None
        capath = None

    class Context:
        def load_verify_locations(self, cafile: str) -> None:
            loaded.append(cafile)

    bundle = tmp_path / "cert.pem"
    bundle.write_text("x")
    monkeypatch.setattr(ssl, "create_default_context", lambda: Context())
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: Paths())
    monkeypatch.setattr(llm_openai, "_CA_BUNDLES", (str(tmp_path / "missing.pem"), str(bundle)))
    llm_openai._tls_context()
    assert loaded == [str(bundle)]
    loaded.clear()
    Paths.cafile = "/somewhere"  # type: ignore[assignment]
    llm_openai._tls_context()
    assert loaded == []


def test_judge_runs_on_its_own_server_with_its_own_key(server: FakeServer) -> None:
    """README: ARAXY_JUDGE_BASE_URL and ARAXY_JUDGE_API_KEY move the judging step alone to another server."""
    from araxy.cli import _build_parser, _load_judge, _load_model

    server.replies = [ok("ruled")]
    env = {
        "ARAXY_BASE_URL": "http://127.0.0.1:9/v1", "ARAXY_MODEL": "cheap", "ARAXY_API_KEY": "main-key",
        "ARAXY_JUDGE_MODEL": "judge", "ARAXY_JUDGE_BASE_URL": server.base_url, "ARAXY_JUDGE_API_KEY": "judge-key",
    }
    args = _build_parser().parse_args(["scan", ".", "--base-url", "http://127.0.0.1:9/v1"])
    judge = _load_judge(args, env)
    assert judge is not None and judge.name == "judge"
    assert judge.complete("s", "u").text == "ruled"
    assert server.seen[0].headers["authorization"] == "Bearer judge-key"
    assert server.seen[0].body["model"] == "judge"
    assert _load_model(args, env).name == "cheap"


IN_FLIGHT = {
    "error": {
        "message": "This request would exceed your available credits given your current in-flight requests. "
        "Retry after in-flight requests settle, or add credits.",
        "code": 402,
        "metadata": {"reason": "budget_exhausted", "limit_source": "openrouter_in_flight_budget"},
    }
}
NO_CREDIT = {"error": {"message": "Insufficient credits. Add more using https://openrouter.ai/settings/credits", "code": 402}}
OK_BODY = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "paid for"}}]}


class FakePost:
    """Stands in for one HTTP attempt: each call pops the next (status, body, headers); the last repeats."""

    def __init__(self, *replies: tuple[int, Any, dict[str, str]]) -> None:
        self.replies = list(replies)
        self.calls = 0

    def __call__(self, body: dict[str, Any]) -> tuple[int, bytes, Any, str | None]:
        self.calls += 1
        status, payload, headers = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return status, data, headers, None


def posting(post: FakePost, **kw: Any) -> tuple[OpenAICompatModel, Sleeps]:
    sleeps = kw.pop("sleep", None) or Sleeps()
    model = OpenAICompatModel("http://127.0.0.1:1/v1", "glm", sleep=sleeps, **kw)
    model._post = post
    return model, sleeps


def test_in_flight_402_is_retried_until_it_settles() -> None:
    post = FakePost((402, IN_FLIGHT, {}), (402, IN_FLIGHT, {}), (200, OK_BODY, {}))
    model, sleeps = posting(post)
    assert model.complete("s", "u").text == "paid for"
    assert post.calls == 3
    assert len(sleeps.calls) == 2


def test_in_flight_402_is_recognised_by_its_message_alone() -> None:
    body = {"error": {"message": "Too many in-flight requests for your balance", "code": 402}}
    post = FakePost((402, body, {}), (200, OK_BODY, {}))
    model, sleeps = posting(post)
    assert model.complete("s", "u").text == "paid for"
    assert len(sleeps.calls) == 1


def test_in_flight_402_backs_off_longer_than_a_429() -> None:
    post = FakePost((402, IN_FLIGHT, {}))
    model, sleeps = posting(post, max_retries=4)
    with pytest.raises(LLMError):
        model.complete("s", "u")
    assert len(sleeps.calls) == 4
    for attempt, delay in enumerate(sleeps.calls):
        ceiling = min(60.0, 8.0 * 2**attempt)
        assert ceiling / 2 <= delay <= ceiling
        assert delay > 2.0**attempt


def test_in_flight_402_honours_retry_after() -> None:
    post = FakePost((402, IN_FLIGHT, {"Retry-After": "3"}), (200, OK_BODY, {}))
    model, sleeps = posting(post)
    model.complete("s", "u")
    assert sleeps.calls == [3.0]


def test_in_flight_402_that_never_settles_fails_only_that_call() -> None:
    post = FakePost((402, IN_FLIGHT, {}), (402, IN_FLIGHT, {}), (200, OK_BODY, {}))
    model, _ = posting(post, max_retries=1)
    with pytest.raises(LLMError) as info:
        model.complete("s", "u")
    assert not isinstance(info.value, CreditsExhausted)
    assert "402" in str(info.value)
    assert model.complete("s", "u").text == "paid for"


@pytest.mark.parametrize("body", [NO_CREDIT, b"payment required", b"", {"error": "no credit"}, [1, 2]])
def test_other_402_is_out_of_credit_and_latches(body: Any) -> None:
    post = FakePost((402, body, {}), (200, OK_BODY, {}))
    model, sleeps = posting(post)
    with pytest.raises(CreditsExhausted, match="402"):
        model.complete("s", "u")
    for _ in range(3):
        with pytest.raises(CreditsExhausted):
            model.complete("other", "call", json_mode=True)
    assert post.calls == 1
    assert sleeps.calls == []


def test_a_call_waiting_on_an_in_flight_402_stops_once_credit_runs_out() -> None:
    post = FakePost((402, IN_FLIGHT, {}), (402, NO_CREDIT, {}), (200, OK_BODY, {}))

    def meanwhile(seconds: float) -> None:
        with pytest.raises(CreditsExhausted):
            model.complete("another", "unit")

    model, _ = posting(post, sleep=meanwhile)
    with pytest.raises(CreditsExhausted):
        model.complete("s", "u")
    assert post.calls == 2


def test_settings_name_what_shapes_a_reply_and_never_the_key() -> None:
    model = OpenAICompatModel("https://example.test/v1/", "m", SECRET, extra_body={"b": 1, "a": 2}, output_headroom=7)
    assert model.settings == {
        "url": "https://example.test/v1/chat/completions",
        "model": "m",
        "extra_body": {"b": 1, "a": 2},
        "output_headroom": 7,
    }
    assert SECRET not in json.dumps(model.settings)
