"""Step 4: try to prove the claim wrong. STUB."""
from __future__ import annotations

from collections.abc import Sequence

from ..types import Hypothesis, Snippet, Unit, Verdict
from .base import StepAgent


class SkepticAgent(StepAgent):
    """An adversarial reviewer whose job is to REFUTE one hypothesis.

    It looks for the reasons a reported bug turns out not to be one: the input is not really
    attacker-controlled; a check, type, length limit, allow-list, escaping or parameterised API
    on the path makes the attack impossible; the code is unreachable or test-only; the claimed
    impact does not follow. It confirms only when it can point at the exact lines that make the
    attack work, quoted verbatim. When it cannot tell from what it is shown, it says uncertain.

    Reply schema: {"status": "confirmed"|"refuted"|"uncertain", "reasoning": str,
                   "confidence": number 0..1, "evidence": [{"line": int, "quote": str}]}
    """

    name = "skeptic"

    def run(self, unit: Unit, hypothesis: Hypothesis, context: Sequence[Snippet] = ()) -> Verdict:
        """Ask once. Evidence gets `file` from whichever of the unit or a context snippet holds
        its line (the unit when ambiguous). Clamp confidence to 0..1. A "confirmed" verdict with
        no evidence is downgraded to "uncertain". At most 8 evidence items."""
        raise NotImplementedError
