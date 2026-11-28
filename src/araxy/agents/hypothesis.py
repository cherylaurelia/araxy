"""Step 3: is that flow a vulnerability, and of what kind? STUB."""
from __future__ import annotations

from collections.abc import Sequence

from ..types import Flow, Hypothesis, Snippet, Unit
from .base import StepAgent


class HypothesisAgent(StepAgent):
    """Turns ONE flow into a precise, falsifiable claim, or declines.

    It must name the weakness class (a CWE id), say what input an attacker sends, what happens,
    and what must be true for it to work. It declines when the sanitizers on the path plainly
    defeat the attack. It describes inputs in words (for example "a filename containing ../
    sequences"); it does not write exploit code.

    Reply schema: {"vulnerable": bool, "cwe": str, "title": str, "attacker_input": str,
                   "impact": str, "preconditions": [str]}
    """

    name = "hypothesis"

    def run(self, unit: Unit, flow: Flow, context: Sequence[Snippet] = ()) -> Hypothesis | None:
        """Ask once. None when vulnerable is false or the title is empty. Normalise cwe to the
        form "CWE-<number>" (accept "78", "cwe 78", "CWE-78: OS Command Injection"); "" if none."""
        raise NotImplementedError
