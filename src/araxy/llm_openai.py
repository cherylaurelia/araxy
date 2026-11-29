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
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from .llm import Completion, CreditsExhausted, LLMError

_RETRYABLE_STATUS = frozenset({408, 429})
_EXCERPT_CHARS = 300
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_BACKOFF_BASE = 1.0
_BACKOFF_CAP = 30.0
_IN_FLIGHT_BACKOFF_BASE = 8.0
_IN_FLIGHT_BACKOFF_CAP = 60.0
_IN_FLIGHT_SOURCE = "openrouter_in_flight_budget"
_RETRY_AFTER_CAP = 120.0
_USER_AGENT = "araxy/0.1"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects, so the Authorization header is never forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


_CA_BUNDLES = (
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
)


def _tls_context() -> ssl.SSLContext:
    """The default verifying context, with the system's CA bundle when Python has none of its own.

    Some Python installs (python.org's macOS build before its certificate script is run) ship
    with no CA store, so every HTTPS request fails. Verification is never relaxed: the context
    still checks the chain and the host name, only against the system's own bundle.
    """
    context = ssl.create_default_context()
    paths = ssl.get_default_verify_paths()
    if paths.cafile is None and paths.capath is None:
        for bundle in _CA_BUNDLES:
            if os.path.isfile(bundle):
                try:
                    context.load_verify_locations(cafile=bundle)
                except (OSError, ssl.SSLError):
                    continue
                break
    return context


class OpenAICompatModel:
    """POST {base_url}/chat/completions.

    - `base_url` like "https://host/v1" (a trailing slash is tolerated).
    - Sends Authorization: Bearer <api_key> only when api_key is non-empty (local servers need none).
    - json_mode=True adds response_format {"type": "json_object"}; if the server rejects that
      with HTTP 400, retry once without it and, when that succeeds, remember not to send it again.
    - Retries on 408/429/5xx and network errors with exponential backoff and jitter (honouring
      Retry-After), up to `max_retries`; anything else, or exhausted retries, raises LLMError
      with the status and a short body excerpt. Never include the API key in an error or log.
    - HTTP 402 has two meanings. When the body says the in-flight limit was hit (OpenRouter
      counts the cost of the requests still running against the balance), it is retried like a
      429 but with a longer backoff, since it clears only when other requests finish. Any other
      402 means the account is out of credit: it raises CreditsExhausted, and so does every
      later call on this instance, without sending a request.
    - Token counts come from the response's `usage` when present, else 0.
    - `extra_body` is merged into every request, for provider switches the protocol does not
      standardise (for example {"reasoning": {"enabled": false}} to stop a model thinking before
      it answers). It cannot replace the model or the messages.
    - `output_headroom` is added to every call's max_tokens, for models whose thinking counts
      against the output limit.
    - A reply cut off at the output limit comes back with `truncated=True`, also when a
      thinking model used the whole limit and wrote no answer.
    - TLS certificates are always verified; when Python has no CA store of its own, the
      system's bundle is used (see `_tls_context`).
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
        extra_body: Mapping[str, Any] | None = None,
        output_headroom: int = 0,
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
            raise ValueError("api_key contains a line break or another character that cannot be sent in a header")
        extra = dict(extra_body or {})
        if not all(isinstance(key, str) for key in extra) or {"model", "messages"} & set(extra):
            raise ValueError("extra_body must be an object with string keys other than model and messages")
        if output_headroom < 0:
            raise ValueError("output_headroom must be >= 0")
        self.name = model
        self._extra_body = extra
        self._output_headroom = output_headroom
        self._url = base_url.strip().rstrip("/") + "/chat/completions"
        self._api_key = api_key
        self._timeout = timeout
        self._max_retries = max_retries
        self._sleep = sleep if sleep is not None else time.sleep
        self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=_tls_context()))
        self._lock = threading.Lock()
        self._json_mode_supported = True
        self._out_of_credit: str | None = None

    def __repr__(self) -> str:
        return f"OpenAICompatModel(url={self._url!r}, model={self.name!r})"

    @property
    def settings(self) -> dict[str, Any]:
        """Everything besides the messages that shapes a reply: the endpoint, the model,
        extra_body and output_headroom. Never the API key."""
        return {
            "url": self._url,
            "model": self.name,
            "extra_body": dict(self._extra_body),
            "output_headroom": self._output_headroom,
        }

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "OpenAICompatModel":
        """Build from ARAXY_BASE_URL, ARAXY_MODEL and ARAXY_API_KEY (optional).

        Optional: ARAXY_EXTRA_BODY (a JSON object merged into every request) and
        ARAXY_OUTPUT_HEADROOM (tokens added to every call's output limit).
        `env` defaults to os.environ. Raise LLMError naming every missing variable.
        """
        env = os.environ if env is None else env
        missing = [k for k in ("ARAXY_BASE_URL", "ARAXY_MODEL") if not env.get(k, "").strip()]
        if missing:
            raise LLMError("missing environment variable(s): " + ", ".join(missing))
        try:
            extra: Any = {}
            if env.get("ARAXY_EXTRA_BODY", "").strip():
                try:
                    extra = json.loads(env["ARAXY_EXTRA_BODY"])
                except (ValueError, RecursionError):
                    raise ValueError("ARAXY_EXTRA_BODY is not valid JSON") from None
                if not isinstance(extra, dict):
                    raise ValueError("ARAXY_EXTRA_BODY must be a JSON object")
            headroom = env.get("ARAXY_OUTPUT_HEADROOM", "").strip()
            if headroom and not (headroom.isascii() and headroom.isdigit() and len(headroom) <= 7):
                raise ValueError("ARAXY_OUTPUT_HEADROOM must be a whole number of tokens")
            return cls(
                env["ARAXY_BASE_URL"],
                env["ARAXY_MODEL"].strip(),
                env.get("ARAXY_API_KEY", "").strip(),
                extra_body=extra,
                output_headroom=int(headroom) if headroom else 0,
            )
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
            "max_tokens": max_tokens + self._output_headroom,
            "temperature": temperature,
        }
        payload = {**self._extra_body, **payload}
        with self._lock:
            use_format = json_mode and self._json_mode_supported
        fell_back = False
        attempt = 0
        while True:
            with self._lock:
                if self._out_of_credit is not None:
                    raise CreditsExhausted(self._out_of_credit)
            body = dict(payload)
            if use_format:
                body["response_format"] = {"type": "json_object"}
            status, data, headers, network_error = self._post(body)
            if 200 <= status < 300:
                if fell_back:
                    with self._lock:
                        self._json_mode_supported = False
                return self._parse(data)
            if status == 400 and use_format and not fell_back:
                use_format = False
                fell_back = True
                continue
            in_flight = status == 402 and _in_flight_limit(data)
            if status == 402 and not in_flight:
                message = f"out of credit: {self._describe(status, data, network_error, attempt)}"
                with self._lock:
                    self._out_of_credit = message
                raise CreditsExhausted(message)
            retryable = network_error is not None or in_flight or status in _RETRYABLE_STATUS or 500 <= status <= 599
            if not retryable or attempt >= self._max_retries:
                raise LLMError(self._describe(status, data, network_error, attempt))
            retry_after = headers.get("Retry-After") if headers else None
            base, cap = (_IN_FLIGHT_BACKOFF_BASE, _IN_FLIGHT_BACKOFF_CAP) if in_flight else (_BACKOFF_BASE, _BACKOFF_CAP)
            self._sleep(self._delay(attempt, retry_after, base, cap))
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
            choice = doc["choices"][0]
            content = choice["message"]["content"]
            truncated = choice.get("finish_reason") == "length"
        except (ValueError, RecursionError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise LLMError(
                f"malformed response ({type(exc).__name__}): {self._excerpt(data)}"
            ) from None
        if content is None and truncated:
            content = ""
        if not isinstance(content, str):
            raise LLMError(f"response has no text content: {self._excerpt(data)}")
        usage = doc.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        return Completion(
            text=content,
            prompt_tokens=_count(usage.get("prompt_tokens")),
            completion_tokens=_count(usage.get("completion_tokens")),
            truncated=truncated,
        )

    def _delay(
        self, attempt: int, retry_after: str | None, base: float = _BACKOFF_BASE, cap: float = _BACKOFF_CAP
    ) -> float:
        """Seconds to wait before the next attempt: Retry-After when given, else a jittered
        exponential backoff from `base`, at most `cap`."""
        honoured = _parse_retry_after(retry_after)
        if honoured is not None:
            return min(honoured, _RETRY_AFTER_CAP)
        ceiling = min(cap, base * 2**attempt)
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
    declared = stream.headers.get("Content-Length", "")
    if declared.isdigit() and not stream.headers.get("Transfer-Encoding") and len(data) < int(declared):
        raise http.client.IncompleteRead(data, int(declared) - len(data))
    return data


def _in_flight_limit(data: bytes) -> bool:
    """Whether a 402 body says the in-flight limit was hit, rather than that the credit is gone."""
    try:
        error = json.loads(data.decode("utf-8")).get("error")
    except (ValueError, RecursionError, AttributeError):
        return False
    if not isinstance(error, dict):
        return False
    metadata = error.get("metadata")
    if isinstance(metadata, dict) and metadata.get("limit_source") == _IN_FLIGHT_SOURCE:
        return True
    message = error.get("message")
    return isinstance(message, str) and "in-flight" in message.lower().replace("in flight", "in-flight")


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
