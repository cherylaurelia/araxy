"""Step 1: where does attacker-controlled data enter this code? STUB."""
from __future__ import annotations

from ..types import EntryPoint, Unit
from .base import StepAgent


class SurfaceAgent(StepAgent):
    """Finds entry points: HTTP handlers and their parameters, CLI arguments, environment,
    files and sockets read, deserialised messages, RPC arguments, database rows written by
    other users, and parameters of exported/public functions a caller outside the trust
    boundary can reach. One job only: list them. It does not judge whether anything is a bug.

    Reply schema: {"entry_points": [{"function": str, "line": int, "input": str, "reason": str}]}
    An empty list is a good answer for code that handles no outside input.
    """

    name = "surface"

    def run(self, unit: Unit) -> list[EntryPoint]:
        """Ask once. Drop entries whose line is outside unit.start_line..unit.end_line, and
        duplicates (same function and input). At most 12 are returned, in line order."""
        raise NotImplementedError
