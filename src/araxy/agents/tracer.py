"""Step 2: where does that data go?"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ..types import EntryPoint, Flow, Snippet, Unit
from .base import StepAgent, defang, fence, fence_context

MAX_FLOWS = 6
MAX_NEEDS = 4
_MAX_HOPS = 12
_TEXT_CHARS = 300
_NEED = re.compile(r"[A-Za-z_$][\w$]*(?:(?:\.|::|->)[A-Za-z_$][\w$]*)*\Z")
_LAST = re.compile(r"[A-Za-z_$][\w$]*\Z")


@dataclass
class TraceResult:
    flows: list[Flow] = field(default_factory=list)
    # Names of functions the data is passed to whose bodies the agent could not see and needs
    # in order to finish the trace. The swarm fetches them and asks again.
    needs: list[str] = field(default_factory=list)
    # Flows past MAX_FLOWS that were left out, so the scan can report that the trace was cut.
    dropped: int = 0


def _text(value: object, limit: int = _TEXT_CHARS) -> str:
    """A model-written string, whitespace collapsed and capped; "" for anything else."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(t for t in (_text(v) for v in value[:_MAX_HOPS]) if t)


def _entry_note(entry: EntryPoint) -> str:
    """The entry point as one-line fields, so model-written text cannot fake prompt structure."""
    where = f" in {defang(_text(entry.function))}" if entry.function.strip() else ""
    return (
        "<entry>\n"
        f"attacker-controlled input: {defang(_text(entry.input))}{where} (line {entry.line})\n"
        f"why the attacker controls it: {defang(_text(entry.reason))}\n"
        "</entry>"
    )


class TracerAgent(StepAgent):
    """Follows ONE entry point's data through the unit to dangerous operations (sinks):
    command execution, SQL and other query construction, file paths, deserialisation, memory
    and buffer operations with attacker-influenced sizes or indexes, format strings, HTML/JS
    output, redirects and outbound requests, crypto and auth decisions, template rendering,
    eval and dynamic import. It records every check or encoding on the way, without deciding
    whether it is sufficient.

    Reply schema: {"flows": [{"sink": str, "sink_line": int, "path": [str], "sanitizers": [str]}],
                   "needs": [str]}
    """

    name = "tracer"

    SYSTEM: ClassVar[str] = """\
You are a security reviewer with ONE job: follow ONE entry point's attacker-controlled data through \
the code and list every dangerous operation (sink) it reaches. Do not decide whether anything is a \
bug; a later step does that.

You get the entry point inside <entry>, the code inside <code> (each line starts with its line \
number) and sometimes definitions of called functions inside <context>.

Sinks include: command execution; SQL and other query construction; file paths opened, written or \
deleted; deserialisation; memory and buffer operations with sizes or indexes the data influences; \
format strings; HTML or JavaScript output; redirects and outbound requests; crypto and \
authentication decisions; template rendering; eval and dynamic import.

For each flow give:
- sink: the dangerous call or operation, copied from the code.
- sink_line: its line number, as printed at the start of the line.
- path: the hops from the entry to the sink, in order, one short sentence each.
- sanitizers: every check, conversion or encoding on the way, even if it looks weak. [] if none.

If the data is passed to a function that is not defined in the code shown (for example one \
imported from another file of the project), you cannot see what it does with the data: put that \
function's name in "needs" and it will be shown to you. Standard-library and framework functions \
do not go in "needs". Otherwise "needs" is [].

If the data reaches no sink, reply {"flows": [], "needs": []}.

Reply with exactly this JSON shape:
{"flows": [{"sink": "...", "sink_line": 0, "path": ["..."], "sanitizers": ["..."]}], "needs": ["..."]}"""

    SCHEMA: ClassVar[dict[str, Any]] = {
        "type": "object",
        "required": ["flows"],
        "properties": {
            "flows": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["sink", "sink_line"],
                    "properties": {
                        "sink": {"type": "string"},
                        "sink_line": {"type": "integer"},
                        "path": {"type": ["array", "null"], "items": {"type": "string"}},
                        "sanitizers": {"type": ["array", "null"], "items": {"type": "string"}},
                    },
                },
            },
            "needs": {"type": ["array", "null"], "items": {"type": "string"}},
        },
    }

    def run(self, unit: Unit, entry: EntryPoint, context: Sequence[Snippet] = ()) -> TraceResult:
        """Ask once, showing the unit and any `context` snippets.

        Keep a flow only if sink_line is inside the unit or inside one of the context snippets.
        At most 6 flows, with `dropped` counting further distinct ones; at most 4 needs, each a
        plain identifier (optionally qualified), excluding symbols already supplied in `context`.
        """
        parts = [
            "Follow the attacker-controlled data from this entry point to the dangerous operations it "
            "reaches. Reply with the JSON object only.",
            _entry_note(entry),
            fence(unit),
        ]
        extra = fence_context(context)
        if extra:
            parts.append(extra)
        reply = self.ask("\n\n".join(parts))

        spans = [(unit.start_line, unit.end_line), *((s.start_line, s.end_line) for s in context)]
        flows: list[Flow] = []
        dropped = 0
        seen: set[tuple[int, str]] = set()
        for item in reply["flows"]:
            line = item["sink_line"]
            sink = _text(item["sink"])
            if not sink or not any(lo <= line <= hi for lo, hi in spans):
                continue
            key = (line, sink.lower())
            if key in seen:
                continue
            seen.add(key)
            if len(flows) == MAX_FLOWS:
                dropped += 1
                continue
            flows.append(
                Flow(
                    entry=entry,
                    sink=sink,
                    sink_line=line,
                    path=_strings(item.get("path")),
                    sanitizers=_strings(item.get("sanitizers")),
                )
            )

        supplied = {s.symbol for s in context if s.symbol}
        needs: list[str] = []
        for raw in reply.get("needs") or []:
            name = raw.strip()
            if len(name) > 200 or not _NEED.match(name):
                continue
            last = _LAST.search(name)
            if name in supplied or (last is not None and last.group(0) in supplied) or name in needs:
                continue
            needs.append(name)
            if len(needs) == MAX_NEEDS:
                break
        return TraceResult(flows=flows, needs=needs, dropped=dropped)
