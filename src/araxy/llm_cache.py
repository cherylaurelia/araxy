"""A ChatModel that keeps every reply on disk, so a rerun never pays twice for the same call.

Each reply is one JSON file in the cache directory, named by the sha256 of everything that
decides it. Files are written to a temporary name and renamed into place, so concurrent calls
and interrupted runs leave either a whole entry or none, with no shared file and no lock.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from dataclasses import asdict
from pathlib import Path

from .llm import ChatModel, Completion


class CachedModel:
    """Wrap `inner`: a call already answered returns the stored Completion, any other call
    asks `inner` and stores the reply.

    - The key is the sha256 of the JSON array [salt, system, user, json_mode, max_tokens,
      temperature]. `salt` is everything else that changes the reply (the server, the model
      and its settings), so two configurations never share an entry.
    - An error from `inner` is raised and never stored. An entry that cannot be read or does
      not hold a Completion counts as a miss and is overwritten. A reply that cannot be
      written is still returned.
    - `hits` and `misses` count the calls of each kind. Thread-safe.
    """

    def __init__(self, inner: ChatModel, directory: str | Path, salt: str):
        self.name = inner.name
        self._inner = inner
        self._directory = Path(directory)
        self._salt = salt
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def complete(
        self,
        system: str,
        user: str,
        *,
        json_mode: bool = False,
        max_tokens: int = 2000,
        temperature: float = 0.0,
    ) -> Completion:
        key = json.dumps([self._salt, system, user, json_mode, max_tokens, temperature])
        path = self._directory / f"{hashlib.sha256(key.encode('utf-8')).hexdigest()}.json"
        stored = _load(path)
        if stored is not None:
            with self._lock:
                self.hits += 1
            return stored
        completion = self._inner.complete(
            system, user, json_mode=json_mode, max_tokens=max_tokens, temperature=temperature
        )
        with self._lock:
            self.misses += 1
        _store(path, completion)
        return completion


def _load(path: Path) -> Completion | None:
    """The Completion stored at `path`, or None when there is none or it is unreadable."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        completion = Completion(
            text=doc["text"],
            prompt_tokens=doc["prompt_tokens"],
            completion_tokens=doc["completion_tokens"],
            truncated=doc["truncated"],
        )
    except (OSError, ValueError, RecursionError, KeyError, TypeError):
        return None
    counts = (completion.prompt_tokens, completion.completion_tokens)
    if not (
        isinstance(completion.text, str)
        and all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in counts)
        and isinstance(completion.truncated, bool)
    ):
        return None
    return completion


def _store(path: Path, completion: Completion) -> None:
    """Write `completion` to `path` through a temporary file in the same directory."""
    try:
        handle, temporary = tempfile.mkstemp(prefix=".", suffix=".tmp", dir=str(path.parent))
    except OSError:
        return
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(asdict(completion), stream)
        os.replace(temporary, path)
    except (OSError, ValueError):
        try:
            os.unlink(temporary)
        except OSError:
            pass
