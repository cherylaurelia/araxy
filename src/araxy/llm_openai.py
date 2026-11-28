"""A ChatModel for any server that speaks the OpenAI chat-completions protocol. STUB.

That covers the hosted APIs of most open-weight models and local servers (vLLM, Ollama,
llama.cpp, LM Studio). Standard library only: urllib, json, ssl.
"""
from __future__ import annotations

from .llm import Completion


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
        sleep=None,
    ):
        raise NotImplementedError

    @classmethod
    def from_env(cls, env=None) -> "OpenAICompatModel":
        """Build from ARAXY_BASE_URL, ARAXY_MODEL and ARAXY_API_KEY (optional).

        `env` defaults to os.environ. Raise LLMError naming every missing variable.
        """
        raise NotImplementedError

    name: str

    def complete(
        self,
        system: str,
        user: str,
        *,
        json_mode: bool = False,
        max_tokens: int = 2000,
        temperature: float = 0.0,
    ) -> Completion:
        raise NotImplementedError
