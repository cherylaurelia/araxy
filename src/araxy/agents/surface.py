"""Step 1: where does attacker-controlled data enter this code?"""
from __future__ import annotations

from typing import Any, ClassVar

from ..types import EntryPoint, Unit
from .base import StepAgent, fence

MAX_ENTRY_POINTS = 12
_TEXT_CHARS = 300


class EntryPoints(list):
    """The entry points kept, plus how many the MAX_ENTRY_POINTS cap left out, so the scan can
    report that its coverage was cut instead of losing them silently."""

    dropped: int = 0


def _text(value: object, limit: int = _TEXT_CHARS) -> str:
    """A model-written string, whitespace collapsed and capped; "" for anything else."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


class SurfaceAgent(StepAgent):
    """Finds entry points: HTTP handlers and their parameters, CLI arguments, environment,
    files and sockets read, deserialised messages, RPC arguments, database rows written by
    other users, and parameters of exported/public functions a caller outside the trust
    boundary can reach. One job only: list them. It does not judge whether anything is a bug.

    Reply schema: {"entry_points": [{"function": str, "line": int, "input": str, "reason": str}]}
    An empty list is a good answer for code that handles no outside input.
    """

    name = "surface"

    SYSTEM: ClassVar[str] = """\
You are a security reviewer with ONE job: list the places where data an attacker controls ENTERS \
the code shown. Do not decide whether anything is a bug; a later step does that.

Entry points include: HTTP handlers and their parameters, headers, cookies and bodies; command-line \
arguments; environment variables; files, sockets and pipes that are read; deserialised messages; \
RPC arguments; database rows other users could have written; and parameters of exported or public \
functions that a caller outside the trust boundary can reach.

For each entry point give:
- function: the function it is in.
- line: the line number where the data enters, as printed at the start of the line.
- input: what is attacker-controlled, in a few words, e.g. "the name query parameter".
- reason: why an attacker can reach it, in one short sentence.

Constants, values the program computes itself and configuration only the owner sets are not entry \
points. Code that handles no outside input has none: reply {"entry_points": []}.

Reply with exactly this JSON shape:
{"entry_points": [{"function": "...", "line": 0, "input": "...", "reason": "..."}]}"""

    SCHEMA: ClassVar[dict[str, Any]] = {
        "type": "object",
        "required": ["entry_points"],
        "properties": {
            "entry_points": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["line", "input"],
                    "properties": {
                        "function": {"type": ["string", "null"]},
                        "line": {"type": "integer"},
                        "input": {"type": "string"},
                        "reason": {"type": ["string", "null"]},
                    },
                },
            }
        },
    }

    def run(self, unit: Unit) -> EntryPoints:
        """Ask once. Drop entries whose line is outside unit.start_line..unit.end_line, and
        duplicates (same function and input). At most 12 are returned, in line order; the
        result's `dropped` counts the ones past the cap."""
        reply = self.ask(
            "List where attacker-controlled data enters this code. Reply with the JSON object only.\n\n"
            + fence(unit)
        )
        found: list[EntryPoint] = []
        seen: set[tuple[str, str]] = set()
        for item in reply["entry_points"]:
            line = item["line"]
            if not unit.start_line <= line <= unit.end_line:
                continue
            function = _text(item.get("function")) or unit.name
            what = _text(item["input"])
            if not what:
                continue
            key = (function.lower(), what.lower())
            if key in seen:
                continue
            seen.add(key)
            found.append(
                EntryPoint(unit_id=unit.id, function=function, line=line, input=what, reason=_text(item.get("reason")))
            )
        found.sort(key=lambda e: e.line)
        kept = EntryPoints(found[:MAX_ENTRY_POINTS])
        kept.dropped = len(found) - len(kept)
        return kept
