"""Step 5: write it up for the person who has to fix it."""
from __future__ import annotations

from typing import Any, ClassVar

from ..llm import LLMError
from ..types import SEVERITIES, Finding, Hypothesis, Unit, Verdict, split_lines
from .base import StepAgent, defang, fence

_TEXT_CHARS = 2000
_FIELD_CHARS = 600


def _flat(text: object, limit: int = _FIELD_CHARS) -> str:
    """Model-written text on one line, capped, so it cannot fake the prompt's structure."""
    return defang(" ".join(str(text).split())[:limit])


def _text(value: object, limit: int = _TEXT_CHARS) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit].rstrip()


def _sink_is_in(unit: Unit, sink: str, line: int) -> bool:
    """Whether `line` of the unit really holds the sink. A sink found in a fetched definition has
    a line number of ANOTHER file, which can fall inside the unit's range by coincidence."""
    rows = split_lines(unit.text)
    if not unit.start_line <= line < unit.start_line + len(rows):
        return False
    needle = " ".join(sink.split())
    return bool(needle) and needle in " ".join(rows[line - unit.start_line].split())


class ReporterAgent(StepAgent):
    """Writes ONE confirmed vulnerability up: a severity, a plain description, the impact, how
    it is triggered (in words, never a working exploit or payload), and a concrete fix that
    names the function or check to change.

    Severity guide: critical = unauthenticated remote code execution, sandbox escape or full
    data compromise; high = code execution or major data exposure needing some access or
    precondition; medium = limited exposure, denial of service, or hard preconditions;
    low = minor leak or hardening gap; info = worth knowing, not exploitable as shown.

    Reply schema: {"severity": one of critical/high/medium/low/info, "description": str,
                   "reproduction": str, "fix": str}
    """

    name = "reporter"

    SYSTEM: ClassVar[str] = """\
You are a security writer with ONE job: write up ONE confirmed vulnerability for the developer who \
has to fix it. Another reviewer has already confirmed it; do not argue about whether it is real.

You get the confirmed claim inside <claim>, the reviewer's ruling inside <verdict> and the code \
inside <code>, with line numbers.

Give:
- severity: one of "critical", "high", "medium", "low", "info".
  critical = unauthenticated remote code execution, sandbox escape or full data compromise;
  high = code execution or major data exposure needing some access or precondition;
  medium = limited exposure, denial of service, or hard preconditions;
  low = minor leak or hardening gap; info = worth knowing, not exploitable as shown.
- description: two to four plain sentences: what is wrong and where.
- reproduction: how the flaw is triggered, described in words. Never write a working exploit, \
payload or command.
- fix: a concrete change that names the function or check to change.

Reply with exactly this JSON shape:
{"severity": "high", "description": "...", "reproduction": "...", "fix": "..."}"""

    SCHEMA: ClassVar[dict[str, Any]] = {
        "type": "object",
        "required": ["severity", "description", "reproduction", "fix"],
        "properties": {
            "severity": {"type": "string", "enum": list(SEVERITIES)},
            "description": {"type": "string"},
            "reproduction": {"type": "string"},
            "fix": {"type": "string"},
        },
    }

    def run(self, unit: Unit, hypothesis: Hypothesis, verdict: Verdict) -> Finding:
        """Ask once and assemble the Finding.

        id "" (assigned later by dedupe); title, cwe, impact from the hypothesis; confidence and
        evidence from the verdict. The location comes from the evidence, never from a line number
        paired with the wrong file: evidence in unit.file gives file = unit.file and line..end_line
        = its smallest and largest line there; when all evidence is in another file (the sink was
        in a fetched definition), that file and its evidence lines are used; with no evidence at
        all, unit.file and the flow's sink_line if the unit holds it, else the unit's first line.
        flow_file / flow_line / flow_end_line = unit.file and the span from the entry point to
        the sink within the unit (with the unit-file evidence), for PR mode.
        trace = the entry point (as "entry: <function> line <n>: <input>"), then the flow's
        path, then "sink: <sink> (line <n>)". If the model call fails with LLMError, still return a Finding
        built from the hypothesis and verdict alone (see `fallback`), so a confirmed bug is never
        lost to a formatting error. BudgetExceeded propagates; the caller uses `fallback`.
        """
        flow, entry = hypothesis.flow, hypothesis.flow.entry
        try:
            reply = self.ask("\n\n".join([
                "Write up this confirmed vulnerability. Reply with the JSON object only.",
                "<claim>\n"
                f"weakness: {_flat(hypothesis.cwe) or 'unknown'}\n"
                f"title: {_flat(hypothesis.title)}\n"
                f"attacker input: {_flat(hypothesis.attacker_input)}\n"
                f"impact: {_flat(hypothesis.impact)}\n"
                f"entry: line {entry.line}: {_flat(entry.input)}\n"
                f"sink: line {flow.sink_line}: {_flat(flow.sink)}\n"
                "</claim>",
                f"<verdict>\n{_flat(verdict.reasoning)}\n</verdict>",
                fence(unit),
            ]))
        except LLMError:
            reply = {}
        return self._assemble(unit, hypothesis, verdict, reply)

    def fallback(self, unit: Unit, hypothesis: Hypothesis, verdict: Verdict) -> Finding:
        """The Finding without a write-up, for when the reporter cannot be asked: severity
        "medium" and the description taken from the verdict's reasoning."""
        return self._assemble(unit, hypothesis, verdict, {})

    @staticmethod
    def _assemble(unit: Unit, hypothesis: Hypothesis, verdict: Verdict, reply: dict[str, Any]) -> Finding:
        flow, entry = hypothesis.flow, hypothesis.flow.entry
        severity = reply.get("severity", "medium")
        description = _text(reply.get("description")) or verdict.reasoning.strip() or hypothesis.title
        file = unit.file
        lines = [e.line for e in verdict.evidence if e.file == file]
        if not lines and verdict.evidence:
            file = verdict.evidence[0].file
            lines = [e.line for e in verdict.evidence if e.file == file]
        if not lines:
            lines = [flow.sink_line if _sink_is_in(unit, flow.sink, flow.sink_line) else unit.start_line]
        # The flow's extent in the unit: entry point, sink (when the unit holds it) and the
        # evidence quoted from the unit's file.
        inside = [entry.line] if unit.start_line <= entry.line <= unit.end_line else []
        if _sink_is_in(unit, flow.sink, flow.sink_line):
            inside.append(flow.sink_line)
        inside += [e.line for e in verdict.evidence if e.file == unit.file]
        function = entry.function.strip() or "unknown"
        trace = [f"entry: {function} line {entry.line}: {entry.input}", *flow.path, f"sink: {flow.sink} (line {flow.sink_line})"]
        return Finding(
            id="",
            title=hypothesis.title,
            cwe=hypothesis.cwe,
            severity=severity if severity in SEVERITIES else "medium",
            confidence=verdict.confidence,
            file=file,
            line=min(lines),
            end_line=max(lines),
            description=description,
            impact=hypothesis.impact,
            reproduction=_text(reply.get("reproduction")) or hypothesis.attacker_input,
            fix=_text(reply.get("fix")),
            evidence=list(verdict.evidence),
            trace=trace,
            flow_file=unit.file if inside else "",
            flow_line=min(inside, default=0),
            flow_end_line=max(inside, default=0),
        )
