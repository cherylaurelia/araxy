"""A ChatModel for any server that speaks the OpenAI chat-completions protocol.

That covers the hosted APIs of most open-weight models and local servers (vLLM, Ollama,
llama.cpp, LM Studio). Standard library only: urllib, json, ssl.
"""
from __future__ import annotations

import email.utils
import http.client
import json
import os
import random
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from .llm import Completion, LLMError

_RETRYABLE_STATUS = frozenset({408, 429})
_EXCERPT_CHARS = 300
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_BACKOFF_BASE = 1.0
_BACKOFF_CAP = 30.0
_RETRY_AFTER_CAP = 120.0
_USER_AGENT = "araxy/0.1"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects, so the Authorization header is never forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class OpenAICompatModel:
    """POST {base_url}/chat/completions.

    - `base_url` like "https://host/v1" (a trailing slash is tolerated).
    - Sends Authorization: Bearer <api_key> only when api_key is non-empty (local servers need none).
    - json_mode=True adds response_format {"type": "json_object"}; if the server rejects that
      with HTTP 400, retry once without it and remember not to send it again.
    - Retries on 408/429/5xx and network errors with exponential backoff and jitter (honouring
      Retry-After), up to `max_retries`; anything else, or exhausted retries, raises LLMError
      with the status and a short body excerpt. Never include the API key in an error or log.
    - Token counts come from the response's `usage` when present, else 0.
    - Thread-safe. `sleep` is injectable so tests do not wait.
    """

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str = "",
        *,
        timeout: float = 120.0,
        max_retries: int = 4,
        sleep: Callable[[float], None] | None = None,
    ):
        parsed = urllib.parse.urlsplit(base_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be an http:// or https:// URL")
        if not model:
            raise ValueError("model must be non-empty")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if any(ord(ch) < 32 or ord(ch) == 127 or ord(ch) > 255 for ch in api_key):
            # Such a key cannot go in an HTTP header, and the library's error would quote it.
            raise ValueError("api_key contains a line break or another character that cannot be sent in a header")
        self.name = model
        self._url = base_url.strip().rstrip("/") + "/chat/completions"
        self._api_key = api_key
        self._timeout = timeout
        self._max_retries = max_retries
        self._sleep = sleep if sleep is not None else time.sleep
        self._opener = urllib.request.build_opener(_NoRedirect())
        self._lock = threading.Lock()
        self._json_mode_supported = True

    def __repr__(self) -> str:
        return f"OpenAICompatModel(url={self._url!r}, model={self.name!r})"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "OpenAICompatModel":
        """Build from ARAXY_BASE_URL, ARAXY_MODEL and ARAXY_API_KEY (optional).

        `env` defaults to os.environ. Raise LLMError naming every missing variable.
        """
        env = os.environ if env is None else env
        missing = [k for k in ("ARAXY_BASE_URL", "ARAXY_MODEL") if not env.get(k, "").strip()]
        if missing:
            raise LLMError("missing environment variable(s): " + ", ".join(missing))
        try:
            return cls(env["ARAXY_BASE_URL"], env["ARAXY_MODEL"].strip(), env.get("ARAXY_API_KEY", "").strip())
        except ValueError as exc:
            raise LLMError(f"invalid configuration: {exc}") from None

    def complete(
        self,
        system: str,
        user: str,
        *,
        json_mode: bool = False,
        max_tokens: int = 2000,
        temperature: float = 0.0,
    ) -> Completion:
        """Send one system and one user message; return the reply text and token counts."""
        payload: dict[str, Any] = {
            "model": self.name,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        with self._lock:
            use_format = json_mode and self._json_mode_supported
        fell_back = False
        attempt = 0
        while True:
            body = dict(payload)
            if use_format:
                body["response_format"] = {"type": "json_object"}
            status, data, headers, network_error = self._post(body)
            if 200 <= status < 300:
                return self._parse(data)
            if status == 400 and use_format and not fell_back:
                with self._lock:
                    self._json_mode_supported = False
                use_format = False
                fell_back = True
                continue
            retryable = network_error is not None or status in _RETRYABLE_STATUS or 500 <= status <= 599
            if not retryable or attempt >= self._max_retries:
                raise LLMError(self._describe(status, data, network_error, attempt))
            self._sleep(self._delay(attempt, headers.get("Retry-After") if headers else None))
            attempt += 1

    def _post(self, body: dict[str, Any]) -> tuple[int, bytes, Any, str | None]:
        """One HTTP attempt: (status, body bytes, response headers, network error text or None)."""
        request = urllib.request.Request(
            self._url, data=json.dumps(body).encode("utf-8"), method="POST"
        )
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", "application/json")
        request.add_header("User-Agent", _USER_AGENT)
        if self._api_key:
            request.add_header("Authorization", f"Bearer {self._api_key}")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                return response.status, _read_limited(response), response.headers, None
        except urllib.error.HTTPError as exc:
            try:
                data = _read_limited(exc)
            except (OSError, http.client.HTTPException, ValueError):
                data = b""
            return exc.code, data, exc.headers, None
        except urllib.error.URLError as exc:
            return 0, b"", None, f"network error: {exc.reason}"
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return 0, b"", None, f"network error: {type(exc).__name__}: {exc}"

    def _parse(self, data: bytes) -> Completion:
        """Turn a 200 body into a Completion, or raise LLMError if it is not one."""
        try:
            doc = json.loads(data.decode("utf-8"))
            content = doc["choices"][0]["message"]["content"]
        except (ValueError, RecursionError, KeyError, IndexError, TypeError) as exc:
            # ValueError covers bad UTF-8, bad JSON and numbers too long to convert.
            raise LLMError(
                f"malformed response ({type(exc).__name__}): {self._excerpt(data)}"
            ) from None
        if not isinstance(content, str):
            raise LLMError(f"response has no text content: {self._excerpt(data)}")
        usage = doc.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        return Completion(
            text=content,
            prompt_tokens=_count(usage.get("prompt_tokens")),
            completion_tokens=_count(usage.get("completion_tokens")),
        )

    def _delay(self, attempt: int, retry_after: str | None) -> float:
        """Seconds to wait before the next attempt."""
        honoured = _parse_retry_after(retry_after)
        if honoured is not None:
            return min(honoured, _RETRY_AFTER_CAP)
        ceiling = min(_BACKOFF_CAP, _BACKOFF_BASE * 2**attempt)
        return ceiling / 2 + random.uniform(0, ceiling / 2)

    def _describe(self, status: int, data: bytes, network_error: str | None, attempt: int) -> str:
        """An error message with the status and a short, key-free body excerpt."""
        tries = f"after {attempt + 1} attempt(s)"
        if network_error is not None:
            return f"{self.name}: {self._redact(network_error)} {tries}"
        return f"{self.name}: HTTP {status} {tries}: {self._excerpt(data)}"

    def _excerpt(self, data: bytes) -> str:
        text = data.decode("utf-8", errors="replace")
        text = self._redact(text)
        text = " ".join(text.split())
        return text[:_EXCERPT_CHARS] + ("..." if len(text) > _EXCERPT_CHARS else "")

    def _redact(self, text: str) -> str:
        return text.replace(self._api_key, "[redacted]") if self._api_key else text


def _read_limited(stream: Any) -> bytes:
    """Read a body, refusing absurdly large ones from a hostile or broken server."""
    data = stream.read(_MAX_RESPONSE_BYTES + 1)
    if len(data) > _MAX_RESPONSE_BYTES:
        raise ValueError("response body too large")
    return data


def _count(value: Any) -> int:
    """A token count from `usage`, or 0 when it is missing or not a sane integer."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _parse_retry_after(value: str | None) -> float | None:
    """Retry-After as seconds (delta-seconds or HTTP-date), or None if absent or unparseable."""
    if not value:
        return None
    value = value.strip()
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        seconds = (when - datetime.now(timezone.utc)).total_seconds()
    if seconds != seconds or seconds in (float("inf"), float("-inf")):
        return None
    return max(0.0, seconds)
