"""Step 5: write it up for the person who has to fix it. STUB."""
from __future__ import annotations

from ..types import Finding, Hypothesis, Unit, Verdict
from .base import StepAgent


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

    def run(self, unit: Unit, hypothesis: Hypothesis, verdict: Verdict) -> Finding:
        """Ask once and assemble the Finding.

        id "" (assigned later by dedupe); title, cwe, impact from the hypothesis; confidence and
        evidence from the verdict; file = unit.file; line = the smallest evidence line in that
        file, else the flow's sink_line; end_line = the largest such line, else line;
        trace = the entry point (as "entry: <function> line <n>: <input>"), then the flow's
        path, then "sink: <sink> (line <n>)". If the model call fails with LLMError, still return a Finding
        built from the hypothesis and verdict alone, with severity "medium" and the description
        taken from the verdict's reasoning, so a confirmed bug is never lost to a formatting error.
        """
        raise NotImplementedError
