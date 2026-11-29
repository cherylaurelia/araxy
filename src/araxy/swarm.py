"""The swarm: every unit of code goes down a line of specialists, many units at once.

unit -> SurfaceAgent -> entry points
     -> TracerAgent (per entry point; may ask for definitions, fetched from SymbolIndex)
     -> HypothesisAgent (per flow)
     -> SkepticAgent (per hypothesis) -> evidence checked against the real files
     -> ReporterAgent (per confirmed hypothesis) -> Finding
then dedupe across units.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from typing import Any

from .agents.hypothesis import HypothesisAgent
from .agents.reporter import ReporterAgent
from .agents.skeptic import SkepticAgent
from .agents.surface import SurfaceAgent
from .agents.tracer import TracerAgent, TraceResult
from .budget import Budget, BudgetExceeded
from .dedupe import dedupe
from .evidence import verify_all
from .llm import ChatModel, LLMError
from .symbols import SymbolIndex
from .types import EntryPoint, Finding, ScanResult, Snippet, Unit

# on_event(kind, data): kind is one of "unit_start", "unit_done", "finding", "error", or one of
# the step records "entries", "flows", "hypothesis", "verdict".
# data always has "unit_id" (str). "finding" adds "finding" (Finding) and "title" (str);
# "error" adds "message" (str); "unit_done" adds "findings" (int, before de-duplication).
# The step records carry what each step said, so a scan can be traced lead by lead:
# "entries" adds "entries" (list[EntryPoint]); "flows" adds "entry" and "flows" (list[Flow]);
# "hypothesis" adds "flow" and "hypothesis" (Hypothesis or None when declined); "verdict" adds
# "hypothesis", "verdict" (Verdict), "kept" (evidence that survived checking) and "outcome"
# ("confirmed", "refuted" or "uncertain", as counted in the stats).
EventHandler = Callable[[str, dict[str, Any]], None]

STEPS = ("surface", "tracer", "hypothesis", "skeptic", "reporter")
_COUNTERS = ("entry_points", "flows", "hypotheses", "confirmed", "refuted", "uncertain", "dropped_evidence")
_SNIPPETS_PER_NEED = 2


@dataclass
class _Outcome:
    """What reviewing one unit produced."""

    findings: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(_COUNTERS, 0))
    errors: list[str] = field(default_factory=list)
    budget_exhausted: bool = False
    reviewed: bool = False  # the first step ran, so the unit was actually looked at

    def absorb(self, part: "_Outcome") -> None:
        """Add what following one entry point produced."""
        self.findings.extend(part.findings)
        self.errors.extend(part.errors)
        for name, value in part.counts.items():
            self.counts[name] += value
        self.budget_exhausted = self.budget_exhausted or part.budget_exhausted


class _Limited:
    """A model behind a shared gate, so at most `concurrency` calls are in flight however many
    units and entry points are being worked on."""

    def __init__(self, model: ChatModel, gate: threading.BoundedSemaphore):
        self._model = model
        self._gate = gate
        self.name = getattr(model, "name", "model")

    def complete(self, system: str, user: str, **kwargs: Any) -> Any:
        with self._gate:
            return self._model.complete(system, user, **kwargs)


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
    - One failing unit must not stop the scan: catch LLMError (and any unexpected exception)
      per unit, record it in result.errors ("<unit id>: <message>") and go on. BudgetExceeded stops submitting new work,
      lets running units finish or fail fast, and sets result.budget_exhausted.
    - Never executes or imports the code under review.
    - Deterministic output: findings are deduped and ranked (araxy.dedupe.dedupe) regardless of
      thread timing.

    Stats: "confirmed" counts verdicts that became findings (before de-duplication); a
    "confirmed" verdict below min_confidence or with no surviving evidence counts as
    "uncertain"; "dropped_evidence" counts quotes that were not found in the files.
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
        unknown = sorted(set(models or {}) - set(STEPS))
        if unknown:
            raise ValueError(f"unknown step name(s) in models: {', '.join(unknown)}; expected {', '.join(STEPS)}")
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        self.files = dict(files)
        self.symbols = symbols
        self.budget = budget if budget is not None else Budget()
        self.concurrency = concurrency
        self.min_confidence = min_confidence
        self.max_context_rounds = max(0, max_context_rounds)
        self.max_context_snippets = max(0, max_context_snippets)
        self._on_event = on_event
        self._event_lock = threading.Lock()
        gate = threading.BoundedSemaphore(concurrency)
        chosen = {step: _Limited((models or {}).get(step, model), gate) for step in STEPS}
        self.surface = SurfaceAgent(chosen["surface"], self.budget)
        self.tracer = TracerAgent(chosen["tracer"], self.budget)
        self.hypothesis = HypothesisAgent(chosen["hypothesis"], self.budget)
        self.skeptic = SkepticAgent(chosen["skeptic"], self.budget)
        self.reporter = ReporterAgent(chosen["reporter"], self.budget)

    def scan(self, units: Sequence[Unit]) -> ScanResult:
        """Review every unit and return the merged result with stats filled in (see ScanResult)."""
        started = time.monotonic()
        before = self.budget.summary()
        outcomes: dict[int, _Outcome] = {}
        stop = threading.Event()
        queue = iter(enumerate(units))
        with (
            ThreadPoolExecutor(max_workers=self.concurrency, thread_name_prefix="araxy") as pool,
            ThreadPoolExecutor(max_workers=self.concurrency, thread_name_prefix="araxy-lead") as leads,
        ):
            pending: dict[Future[_Outcome], int] = {}

            def fill() -> None:
                while not stop.is_set() and len(pending) < self.concurrency:
                    item = next(queue, None)
                    if item is None:
                        return
                    pending[pool.submit(self._review, item[1], stop, leads)] = item[0]

            fill()
            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    index = pending.pop(future)
                    outcome = future.result()
                    outcomes[index] = outcome
                    if outcome.budget_exhausted:
                        stop.set()
                fill()

        ordered = [outcomes[i] for i in sorted(outcomes)]
        after = self.budget.summary()
        # "units" counts units a model actually looked at, not ones the budget turned away.
        stats: dict[str, Any] = {"units": sum(o.reviewed for o in ordered), "units_total": len(units)}
        for name in _COUNTERS:
            stats[name] = sum(o.counts[name] for o in ordered)
        errors = [e for o in ordered for e in o.errors]
        stats["errors"] = len(errors)
        for name in ("llm_calls", "prompt_tokens", "completion_tokens"):
            stats[name] = after[name] - before[name]
        stats["seconds"] = round(time.monotonic() - started, 3)
        return ScanResult(
            findings=dedupe([f for o in ordered for f in o.findings]),
            stats=stats,
            errors=errors,
            budget_exhausted=any(o.budget_exhausted for o in ordered) or (stop.is_set() and len(ordered) < len(units)),
        )

    # -- one unit -----------------------------------------------------------------------------

    def _emit(self, kind: str, data: dict[str, Any]) -> None:
        if self._on_event is None:
            return
        with self._event_lock:
            try:
                self._on_event(kind, data)
            except Exception:  # noqa: BLE001 - a broken progress printer must not stop the scan
                pass

    def _review(self, unit: Unit, stop: threading.Event, leads: ThreadPoolExecutor) -> _Outcome:
        """One unit: find its entry points, then follow them side by side on the `leads` pool.
        Results are merged in entry-point order, so the output does not depend on timing."""
        outcome = _Outcome()
        self._emit("unit_start", {"unit_id": unit.id})
        try:
            if stop.is_set():
                raise BudgetExceeded("budget spent before this unit started")
            entries = self.surface.run(unit)
            outcome.reviewed = True
            if getattr(entries, "dropped", 0):  # a cut lead list is an incomplete review, not a clean one
                self._failed(unit, outcome, f"{entries.dropped} entry points past the first {len(entries)} were not traced")
            self._emit("entries", {"unit_id": unit.id, "entries": entries})
            outcome.counts["entry_points"] += len(entries)
            for part in leads.map(lambda entry: self._lead(unit, entry), entries):
                outcome.absorb(part)
        except BudgetExceeded:
            outcome.budget_exhausted = True
        except LLMError as exc:
            self._failed(unit, outcome, str(exc))
        except Exception as exc:  # noqa: BLE001 - one unit's surprise must not discard the whole scan
            self._failed(unit, outcome, f"unexpected {type(exc).__name__}: {str(exc)[:300]}")
        self._emit("unit_done", {"unit_id": unit.id, "findings": len(outcome.findings)})
        return outcome

    def _lead(self, unit: Unit, entry: EntryPoint) -> _Outcome:
        """Follow one entry point. Never raises: what went wrong is recorded in the outcome."""
        part = _Outcome()
        try:
            self._follow(unit, entry, part)
        except BudgetExceeded:
            part.budget_exhausted = True
        except LLMError as exc:
            self._failed(unit, part, str(exc))
        except Exception as exc:  # noqa: BLE001 - one lead's surprise must not discard the rest
            self._failed(unit, part, f"unexpected {type(exc).__name__}: {str(exc)[:300]}")
        return part

    def _failed(self, unit: Unit, outcome: _Outcome, message: str) -> None:
        text = f"{unit.id}: {message}"
        outcome.errors.append(text)
        self._emit("error", {"unit_id": unit.id, "message": text})

    def _trace(self, unit: Unit, entry: EntryPoint) -> tuple[TraceResult, list[Snippet]]:
        """Trace one entry point, fetching definitions the tracer asks for in bounded rounds."""
        context: list[Snippet] = []
        result = self.tracer.run(unit, entry, context)
        rounds = 0
        while (
            self.symbols is not None
            and result.needs
            and rounds < self.max_context_rounds
            and len(context) < self.max_context_snippets
        ):
            rounds += 1
            added = False
            for need in result.needs:
                for snippet in self.symbols.lookup(need, limit=_SNIPPETS_PER_NEED, prefer_file=unit.file):
                    if len(context) >= self.max_context_snippets:
                        break
                    if snippet.file == unit.file and snippet.start_line >= unit.start_line and snippet.end_line <= unit.end_line:
                        continue  # already visible in the unit
                    if any(s.file == snippet.file and s.start_line == snippet.start_line for s in context):
                        continue
                    context.append(snippet)
                    added = True
            if not added:
                break
            result = self.tracer.run(unit, entry, context)
        return result, context

    def _follow(self, unit: Unit, entry: EntryPoint, outcome: _Outcome) -> None:
        """Take one entry point down the line. A step that gets no usable answer loses that one
        lead (recorded as an error, so the scan reports itself incomplete), not the whole unit."""
        try:
            trace, context = self._trace(unit, entry)
        except LLMError as exc:
            self._failed(unit, outcome, f"entry at line {entry.line}: {exc}")
            return
        self._emit("flows", {"unit_id": unit.id, "entry": entry, "flows": trace.flows})
        if getattr(trace, "dropped", 0):
            self._failed(unit, outcome, f"entry at line {entry.line}: {trace.dropped} flows past the first {len(trace.flows)} were not checked")
        for flow in trace.flows:
            outcome.counts["flows"] += 1
            try:
                hypothesis = self.hypothesis.run(unit, flow, context)
                self._emit("hypothesis", {"unit_id": unit.id, "flow": flow, "hypothesis": hypothesis})
                if hypothesis is None:
                    continue
                outcome.counts["hypotheses"] += 1
                verdict = self.skeptic.run(unit, hypothesis, context)
            except LLMError as exc:
                self._failed(unit, outcome, f"flow to line {flow.sink_line}: {exc}")
                continue
            kept, dropped = verify_all(verdict.evidence, self.files)
            outcome.counts["dropped_evidence"] += len(dropped)
            if verdict.status == "refuted":
                result = "refuted"
            elif verdict.status != "confirmed" or verdict.confidence < self.min_confidence or not kept:
                result = "uncertain"
            else:
                result = "confirmed"
            outcome.counts[result] += 1
            self._emit(
                "verdict",
                {"unit_id": unit.id, "hypothesis": hypothesis, "verdict": verdict, "kept": kept, "outcome": result},
            )
            if result != "confirmed":
                continue
            confirmed = replace(verdict, evidence=tuple(kept))
            out_of_budget: BudgetExceeded | None = None
            try:
                finding = self.reporter.run(unit, hypothesis, confirmed)
            except BudgetExceeded as exc:
                # The bug is confirmed; only its write-up is missing. Keep it, then stop.
                finding, out_of_budget = self.reporter.fallback(unit, hypothesis, confirmed), exc
            outcome.findings.append(finding)
            self._emit("finding", {"unit_id": unit.id, "finding": finding, "title": finding.title})
            if out_of_budget is not None:
                raise out_of_budget
