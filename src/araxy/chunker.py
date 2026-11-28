"""Cutting a file into units an agent can hold in its head. STUB."""
from __future__ import annotations

from .types import SourceFile, Unit


def chunk_file(source: SourceFile, *, max_lines: int = 160, overlap: int = 12) -> list[Unit]:
    """Split a file into Units covering every non-blank line, in order.

    Prefer to cut at top-level definition boundaries, using per-language heuristics and no
    third-party parser:
    - Python: `def` / `async def` / `class` at column 0 (keep decorators and the comment block
      directly above with the definition).
    - Brace languages (c, cpp, go, rust, java, kotlin, javascript, typescript, csharp, php,
      swift, scala): a definition starts at a line with no indentation that begins a function,
      method, class, struct, impl or similar, and ends where its braces balance (ignore braces
      inside strings and comments as best you can).
    - Ruby: `def` / `class` / `module` ... matching `end` at the same indentation.
    - Anything else, or when no boundary is found: fixed windows.
    Rules: a Unit never exceeds max_lines; a definition longer than that is split into windows
    of max_lines that overlap by `overlap` lines. Consecutive small definitions are packed into
    one Unit up to max_lines. Leading imports/includes/globals form a preamble that is packed
    with what follows. `name` is the first definition's identifier when the Unit holds
    definitions, else "". `text` is the exact source lines start_line..end_line joined with
    "\n". An empty or whitespace-only file yields [].
    """
    raise NotImplementedError
