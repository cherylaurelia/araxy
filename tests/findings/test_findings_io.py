"""Failing tests for the proven defects in the model I/O and validation layer (see the climb brief)."""
from __future__ import annotations

import json
import socket
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from araxy.dedupe import dedupe
from araxy.diff import mark_introduced
from araxy.jsonio import ask_json
from araxy.llm import Completion, LLMError, ScriptedModel
from araxy.llm_openai import OpenAICompatModel
from araxy.types import Evidence, Finding

Respond = Callable[[BaseHTTPRequestHandler, dict[str, Any], int], None]


class _Server:
    """A chat-completions server on 127.0.0.1; `respond(handler, request_body, request_number)` answers."""

    def __init__(self, respond: Respond) -> None:
        self.seen: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                outer.seen.append(json.loads(raw))
                respond(self, outer.seen[-1], len(outer.seen))

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, args=(0.01,), daemon=True).start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def serve() -> Iterator[Callable[[Respond], _Server]]:
    started: list[_Server] = []

    def start(respond: Respond) -> _Server:
        started.append(_Server(respond))
        return started[-1]

    yield start
    for srv in started:
        srv.close()


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes, content_length: int | None = None) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body) if content_length is None else content_length))
    handler.end_headers()
    handler.wfile.write(body)


def _ok(text: str) -> bytes:
    return json.dumps({"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}).encode()


def _model(srv: _Server) -> OpenAICompatModel:
    return OpenAICompatModel(srv.base_url, "tiny-model", sleep=lambda seconds: None, timeout=5.0)


def test_I1_cut_off_reply_with_a_complete_inner_object_is_asked_again_with_more_room() -> None:
    """README.md:201 "A reply that is cut off at the output limit is asked again with more room, up to four times the limit." """
    base = 500
    rooms: list[int] = []

    class CutOff:
        name = "cut-off"

        def complete(self, system: str, user: str, *, json_mode: bool = False, max_tokens: int = 2000, temperature: float = 0.0) -> Completion:
            rooms.append(max_tokens)
            text = '{"flows": [{"sink": "os.system(cmd)", "sink_line": 12}, {"sink": "eval(x)", "sink_li'
            return Completion(text=text, truncated=True)

    schema = {"type": "object", "required": ["flows"], "properties": {"flows": {"type": "array"}}}
    with pytest.raises(LLMError):
        ask_json(CutOff(), "system", "user", schema, retries=3, max_tokens=base)
    assert len(rooms) == 4
    assert rooms[1] > rooms[0], f"the output limit never grew: {rooms}"
    assert max(rooms) == 4 * base and all(r <= 4 * base for r in rooms), rooms


def _chain(title: str, confidence: float, helper: str) -> Finding:
    return Finding(
        id="", title=title, cwe="CWE-78", severity="high", confidence=confidence, file="app.py", line=50, end_line=50,
        description="d", impact="i", reproduction="r", fix="x",
        evidence=[Evidence("app.py", 50, "os.system(cmd)")],
        hop_spans=[("app.py", 10, 12), (helper, 3, 5), ("app.py", 50, 50)],
    )


def test_I2_merged_findings_keep_every_chains_hop_spans_for_mark_introduced() -> None:
    """types.py hop_spans: "every hop of the chain, so a change in the middle of any hop (a removed check in a helper) counts as touching the flaw"."""
    introduced: dict[str, bool | None] = {}
    for helper in ("helpers.py", "utils.py"):  # one chain wins the merge, the other loses it
        merged = dedupe([_chain("via helpers", 0.9, "helpers.py"), _chain("via utils", 0.5, "utils.py")])
        assert len(merged) == 1
        mark_introduced(merged, {helper: [(3, 5)]})  # the change edits only that chain's helper
        introduced[helper] = merged[0].introduced_by_change
    assert introduced == {"helpers.py": True, "utils.py": True}


def test_I3_a_200_reply_cut_short_by_a_dropped_connection_is_retried(serve: Callable[[Respond], _Server]) -> None:
    """llm_openai.py docstring: "Retries on 408/429/5xx and network errors with exponential backoff and jitter"."""
    good = _ok("hi")

    def respond(handler: BaseHTTPRequestHandler, body: dict[str, Any], n: int) -> None:
        if n == 1:  # promise 500 bytes, send 10, drop the connection
            _send(handler, 200, good[:10], content_length=500)
            handler.close_connection = True
            handler.connection.shutdown(socket.SHUT_RDWR)
        else:
            _send(handler, 200, good)

    srv = serve(respond)
    try:
        outcome: Completion | LLMError = _model(srv).complete("system", "user")
    except LLMError as exc:
        outcome = exc
    assert isinstance(outcome, Completion), f"gave up after {len(srv.seen)} request(s): {outcome}"
    assert outcome.text == "hi" and len(srv.seen) == 2


def test_I4_a_400_that_is_not_about_response_format_keeps_json_mode_on(serve: Callable[[Respond], _Server]) -> None:
    """llm_openai.py docstring: JSON mode is dropped when "the server rejects that [response_format] with HTTP 400"; a 400 that persists without it was not about the format."""

    def respond(handler: BaseHTTPRequestHandler, body: dict[str, Any], n: int) -> None:
        if "TOO_LONG" in body["messages"][1]["content"]:  # rejected with or without response_format
            _send(handler, 400, b'{"error": "context length exceeded"}')
        else:
            _send(handler, 200, _ok('{"a": 1}'))

    srv = serve(respond)
    model = _model(srv)
    with pytest.raises(LLMError):
        model.complete("system", "TOO_LONG " * 3, json_mode=True)
    model.complete("system", "a normal prompt", json_mode=True)
    assert "response_format" in srv.seen[-1], "a healthy later call was sent without response_format"


def test_I5_a_repeated_deeply_nested_answer_is_the_one_distinct_object() -> None:
    """jsonio.ask_json docstring: "It must hold exactly one distinct object"; failures raise LLMError, never RecursionError."""
    depth = 600
    answer = '{"x": ' + "[" * depth + "]" * depth + "}"
    model = ScriptedModel([answer + "\n" + answer, '{"x": "second reply"}'])
    try:
        got: Any = ask_json(model, "system", "user", {"type": "object", "required": ["x"]})
    except RecursionError:
        got = None
    assert isinstance(got, dict) and isinstance(got["x"], list), "the repeated answer raised RecursionError"
    assert len(model.calls) == 1


def test_I6_dedupe_is_idempotent() -> None:
    """dedupe.py docstring: "Merging is transitive"; same_flaw: "nearness is not sameness", so a second pass must not merge more."""

    def at(line: int, evidence_line: int) -> Finding:
        return Finding(
            id="", title=f"command injection at {line}", cwe="CWE-78", severity="high", confidence=0.8, file="a.py",
            line=line, end_line=line, description="d", impact="i", reproduction="r", fix="x",
            evidence=[Evidence("a.py", evidence_line, "q")],
        )

    # a and b quote the same source line; c is a separate bug between them
    once = dedupe([at(10, 5), at(20, 5), at(15, 15)])
    twice = dedupe(once)
    assert [(f.line, f.end_line) for f in twice] == [(f.line, f.end_line) for f in once]
    assert twice == once
