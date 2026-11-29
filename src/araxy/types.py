"""The data that flows between the steps of a scan. No behaviour beyond small helpers.

Every other module codes against these types; do not change a field without changing its users.
Line numbers are 1-based and inclusive everywhere. Paths are repo-relative, with forward slashes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
VerdictStatus = Literal["confirmed", "refuted", "uncertain"]


def split_lines(text: str) -> list[str]:
    """The lines of `text` as git, editors and SARIF viewers count them: broken at "\n" only.

    str.splitlines() also breaks at form feeds, vertical tabs, lone carriage returns and several
    Unicode separators, which would shift every later line number away from the one git reports.
    A trailing "\r" (Windows line ending) is removed from each line; a final newline does not
    start another line.
    """
    if not text:
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


# Characters inside one line that a reader may take for a line break. Shown to agents as a space,
# so text after them cannot pose as a line without a line number. All of them count as whitespace
# when evidence is compared, so quotes still match.
# Characters that end a line in some languages but not for git: a lone CR ends a line for Python,
# JavaScript, Java and C#; NEL, LS and PS for JavaScript or C#. Shown as a space, code after one
# would look like part of a comment, so they are shown as visible markers. The other separators
# are only whitespace in those languages.
LINE_ENDS = {"\r": "[CR]", "\x85": "[NEL]", "\u2028": "[LS]", "\u2029": "[PS]"}
_BREAKS = str.maketrans({**{ch: " " for ch in "\x0b\x0c\x1c\x1d\x1e"}, **LINE_ENDS})


def shown(line: str) -> str:
    """One line as the agents are shown it."""
    return line.translate(_BREAKS)


def _numbered(text: str, start_line: int, end_line: int) -> str:
    width = len(str(end_line))
    return "\n".join(
        f"{n:>{width}}| {line.translate(_BREAKS)}" for n, line in enumerate(split_lines(text), start_line)
    )


@dataclass(frozen=True)
class SourceFile:
    """One file of the code under review."""

    path: str
    language: str
    text: str

    @property
    def lines(self) -> list[str]:
        return split_lines(self.text)


@dataclass(frozen=True)
class Unit:
    """A piece of one file small enough to hand to an agent: usually one function or a short run of them."""

    file: str
    language: str
    start_line: int
    end_line: int
    text: str
    name: str = ""  # the function or class it holds, when known
    part: int = 0  # the window number, when one line too long for a unit is cut into several

    @property
    def id(self) -> str:
        base = f"{self.file}:{self.start_line}-{self.end_line}"
        return f"{base}~{self.part}" if self.part else base

    def numbered(self) -> str:
        """The text with each line prefixed by its real line number, so agents can cite lines."""
        return _numbered(self.text, self.start_line, self.end_line)


@dataclass(frozen=True)
class Snippet:
    """Extra context fetched for an agent: the definition of a symbol it asked about."""

    file: str
    start_line: int
    end_line: int
    text: str
    symbol: str = ""

    def numbered(self) -> str:
        return _numbered(self.text, self.start_line, self.end_line)


@dataclass(frozen=True)
class EntryPoint:
    """Step 1 output: a place where data an attacker controls enters the code."""

    unit_id: str
    function: str
    line: int
    input: str  # what is attacker-controlled, e.g. "the `name` query parameter"
    reason: str  # why it is reachable by an attacker


@dataclass(frozen=True)
class Flow:
    """Step 2 output: attacker-controlled data reaching an operation that is dangerous if the data is hostile."""

    entry: EntryPoint
    sink: str  # the dangerous operation, e.g. "subprocess.run(cmd, shell=True)"
    sink_line: int
    path: tuple[str, ...] = ()  # the hops from entry to sink, in order, one short sentence each
    sanitizers: tuple[str, ...] = ()  # checks or encodings seen on the way (may be insufficient)


@dataclass(frozen=True)
class Hypothesis:
    """Step 3 output: a concrete claim that a flow is exploitable."""

    flow: Flow
    cwe: str  # "CWE-78"
    title: str
    attacker_input: str  # the shape of input that triggers it
    impact: str
    preconditions: tuple[str, ...] = ()


@dataclass(frozen=True)
class Evidence:
    """A verbatim line of the reviewed code that a claim rests on."""

    file: str
    line: int
    quote: str


@dataclass(frozen=True)
class Verdict:
    """Step 4 output: the sceptic's ruling on a hypothesis."""

    status: VerdictStatus
    reasoning: str
    evidence: tuple[Evidence, ...] = ()
    confidence: float = 0.0  # 0..1


@dataclass
class Finding:
    """Step 5 output: a vulnerability worth a human's time."""

    id: str
    title: str
    cwe: str
    severity: Severity
    confidence: float
    file: str
    line: int
    end_line: int
    description: str
    impact: str
    reproduction: str  # how the flaw is triggered, in words; never a weaponised exploit
    fix: str
    evidence: list[Evidence] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)
    introduced_by_change: bool | None = None  # PR mode: did the change touch this flow?
    # Where the flow runs in the reviewed unit: that unit's file, and the lines from the entry
    # point to the sink (0 when unknown). PR mode uses it: a change that edits any line in
    # between (a new source of input, a removed check) has touched the flaw, even when the
    # quoted sink line is old.
    flow_file: str = ""
    flow_line: int = 0
    flow_end_line: int = 0
    # Set by the bug-review line (araxy.review): the kind of defect ("logic", "crash", "api", ...).
    # Empty for findings of the security line, which carry a CWE instead.
    category: str = ""
    # Set by the claim-graph engine: (file, first line, last line) of every hop of the chain, so a
    # change in the middle of any hop (a removed check in a helper) counts as touching the flaw.
    hop_spans: list[tuple[str, int, int]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        data = dict(data)
        data["evidence"] = [Evidence(**e) for e in data.get("evidence", [])]
        data["trace"] = list(data.get("trace", []))
        data["hop_spans"] = [tuple(span) for span in data.get("hop_spans", [])]
        return cls(**data)


@dataclass
class ScanResult:
    """Everything a scan produced."""

    findings: list[Finding] = field(default_factory=list)
    # counters: units, entry_points, flows, hypotheses, confirmed, refuted, uncertain,
    # dropped_evidence, errors, llm_calls, prompt_tokens, completion_tokens, seconds
    stats: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    budget_exhausted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "stats": dict(self.stats),
            "errors": list(self.errors),
            "budget_exhausted": self.budget_exhausted,
        }
