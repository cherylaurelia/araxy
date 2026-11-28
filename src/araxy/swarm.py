"""The swarm: every unit of code goes down a line of specialists, many units at once. STUB.

unit -> SurfaceAgent -> entry points
     -> TracerAgent (per entry point; may ask for definitions, fetched from SymbolIndex)
     -> HypothesisAgent (per flow)
     -> SkepticAgent (per hypothesis) -> evidence checked against the real files
     -> ReporterAgent (per confirmed hypothesis) -> Finding
then dedupe across units.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .budget import Budget
from .llm import ChatModel
from .symbols import SymbolIndex
from .types import ScanResult, Unit

# on_event(kind, data): kind is one of "unit_start", "unit_done", "finding", "error".
EventHandler = Callable[[str, dict[str, Any]], None]


class Swarm:
    """Runs the pipeline over units with a thread pool.

    - `files`: repo-relative path -> full text, used to verify evidence (araxy.evidence).
    - `symbols`: when given, a TracerAgent's `needs` are looked up (prefer_file = the unit's
      file) and the trace is asked again with that context, for at most `max_context_rounds`
      rounds and `max_context_snippets` snippets in total. The same context is then shown to
      the hypothesis and skeptic agents.
    - A hypothesis becomes a Finding only if the skeptic says "confirmed" with confidence >=
      `min_confidence` AND at least one piece of its evidence survives verify_all. Count the
      rest in stats (refuted, uncertain, dropped_evidence).
    - `models` may map a step name ("surface", "tracer", "hypothesis", "skeptic", "reporter")
      to a different ChatModel, so a stronger model can be used for one step; others use `model`.
    - One failing unit must not stop the scan: catch LLMError per unit, record it in
      result.errors ("<unit id>: <message>") and go on. BudgetExceeded stops submitting new work,
      lets running units finish or fail fast, and sets result.budget_exhausted.
    - Never executes or imports the code under review.
    - Deterministic output: findings are deduped and ranked (araxy.dedupe.dedupe) regardless of
      thread timing.
    """

    def __init__(
        self,
        model: ChatModel,
        *,
        files: Mapping[str, str],
        symbols: SymbolIndex | None = None,
        budget: Budget | None = None,
        models: Mapping[str, ChatModel] | None = None,
        concurrency: int = 8,
        min_confidence: float = 0.6,
        max_context_rounds: int = 2,
        max_context_snippets: int = 6,
        on_event: EventHandler | None = None,
    ):
        raise NotImplementedError

    def scan(self, units: Sequence[Unit]) -> ScanResult:
        """Review every unit and return the merged result with stats filled in (see ScanResult)."""
        raise NotImplementedError
