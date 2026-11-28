"""Step 2: where does that data go? STUB."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from ..types import EntryPoint, Flow, Snippet, Unit
from .base import StepAgent


@dataclass
class TraceResult:
    flows: list[Flow] = field(default_factory=list)
    # Names of functions the data is passed to whose bodies the agent could not see and needs
    # in order to finish the trace. The swarm fetches them and asks again.
    needs: list[str] = field(default_factory=list)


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

    def run(self, unit: Unit, entry: EntryPoint, context: Sequence[Snippet] = ()) -> TraceResult:
        """Ask once, showing the unit and any `context` snippets.

        Keep a flow only if sink_line is inside the unit or inside one of the context snippets.
        At most 6 flows; at most 4 needs, each a plain identifier (optionally qualified),
        excluding symbols already supplied in `context`.
        """
        raise NotImplementedError
