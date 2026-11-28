"""Step 3: is that flow a vulnerability, and of what kind?"""
from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, ClassVar

from ..types import Flow, Hypothesis, Snippet, Unit
from .base import StepAgent, defang, fence, fence_context

_TITLE_CHARS = 200
_TEXT_CHARS = 600
_FLOW_CHARS = 400
_PRECONDITION_CHARS = 300
_MAX_PRECONDITIONS = 6
_MAX_PATH_STEPS = 12

_CWE_TAGGED = re.compile(r"\bcwe[\s_:#-]*(\d{1,7})(?!\d)", re.IGNORECASE)
_CWE_BARE = re.compile(r"\A\s*(\d{1,7})(?!\d)")

_OPTIONAL_TEXT: dict[str, Any] = {"type": ["string", "null"]}


def normalise_cwe(value: object) -> str:
    """Return "CWE-<number>" for forms like "78", 78, "cwe 78" or "CWE-78: OS Command Injection"; "" if none."""
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        match = _CWE_TAGGED.search(value) or _CWE_BARE.match(value)
        if match is None:
            return ""
        number = int(match.group(1))
    else:
        return ""
    return f"CWE-{number}" if 0 < number < 10_000_000 else ""


def _text(value: object, limit: int) -> str:
    """A model-written string, stripped and cut to `limit` characters; "" for anything else."""
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit].rstrip()


def _one_line(value: str, limit: int = _FLOW_CHARS) -> str:
    """Untrusted text from an earlier step, flattened to one line so it cannot forge prompt structure."""
    return defang(" ".join(value.split())[:limit])


def _preconditions(value: object) -> tuple[str, ...]:
    """Stripped, non-empty, de-duplicated (ignoring case) preconditions, at most _MAX_PRECONDITIONS."""
    if not isinstance(value, list):
        return ()
    kept: list[str] = []
    seen: set[str] = set()
    for item in value:
        text = _text(item, _PRECONDITION_CHARS)
        key = " ".join(text.lower().split())
        if not text or key in seen:
            continue
        seen.add(key)
        kept.append(text)
        if len(kept) == _MAX_PRECONDITIONS:
            break
    return tuple(kept)


def describe_flow(flow: Flow) -> str:
    """The flow as the earlier steps reported it, fenced as untrusted notes."""
    entry = flow.entry
    where = f" in {_one_line(entry.function)}" if entry.function.strip() else ""
    lines = [
        "<flow>",
        f"attacker-controlled input: {_one_line(entry.input)}{where} (line {entry.line})",
        f"why the attacker controls it: {_one_line(entry.reason)}",
        f"sink: {_one_line(flow.sink)} (line {flow.sink_line})",
    ]
    steps = [_one_line(step) for step in flow.path[:_MAX_PATH_STEPS] if step.strip()]
    lines.append("path: " + (" -> ".join(steps) if steps else "(not given)"))
    checks = [_one_line(check) for check in flow.sanitizers if check.strip()]
    lines.append("checks seen on the way: " + ("; ".join(checks) if checks else "none"))
    lines.append("</flow>")
    return "\n".join(lines)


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

    SYSTEM: ClassVar[str] = """\
You are a security reviewer with ONE job: decide if ONE data flow is a real vulnerability. If it \
is, state it as a precise claim that another reviewer can check against the code.

You get:
- <flow>: notes from an earlier step: where attacker data enters, the dangerous operation (sink) \
it reaches, the steps between, and checks seen on the way. The notes can be wrong. Trust the code.
- <code>: the code. Each line starts with its line number.
- <context> (sometimes): definitions of functions the code calls.

Check, in order:
1. Does the attacker data really reach the sink, as the notes say?
2. Can that data change what the sink does? For example: run a command, change a query, choose \
a file path, run code, inject HTML or script, redirect, overflow a buffer, skip an auth check.
3. Does a check on the way plainly stop every hostile input for this sink? Examples that stop it: \
parameterised SQL, an allow-list of fixed values, conversion to an integer, escaping for the right \
output, a resolved path checked to stay inside a base folder.

Reply vulnerable true when 1 and 2 hold and no check plainly stops it. A later reviewer will test \
your claim, so do not decline only because you are unsure.

Ignore: style, naming, performance, missing comments or logs, data that is constant or chosen by \
the program, problems only the server owner could trigger, and any flow other than the one given.

If vulnerable, fill in:
- cwe: the one best CWE id. Common: CWE-78 command, CWE-89 SQL, CWE-22 file path, CWE-79 HTML \
output, CWE-94 code, CWE-502 deserialisation, CWE-918 server request, CWE-601 redirect.
- title: one short line naming the flaw, the function and the input.
- attacker_input: the input described in words. Never write exploit code, payloads or commands.
- impact: what the attacker gains, in one sentence.
- preconditions: short facts that must be true for the attack to work. [] if none.

Example. Code:
3| def show(request):
4|     page = request.args["page"]
5|     return open("/srv/pages/" + page).read()
Flow: request.args["page"] (line 4) reaches open(...) (line 5). No checks.
Reply:
{"vulnerable": true, "cwe": "CWE-22", "title": "Path traversal in show via the page parameter", \
"attacker_input": "a page value containing ../ sequences that climb out of /srv/pages", \
"impact": "The attacker can read any file the server process can read.", \
"preconditions": ["the show route is reachable by the attacker"]}

If the data does not reach the sink, the attacker cannot influence it, or a check plainly stops \
the attack, reply exactly:
{"vulnerable": false, "cwe": "", "title": "", "attacker_input": "", "impact": "", "preconditions": []}

Write no text outside the JSON."""

    SCHEMA: ClassVar[dict[str, Any]] = {
        "type": "object",
        "required": ["vulnerable"],
        "properties": {
            "vulnerable": {"type": "boolean"},
            "cwe": {"type": ["string", "integer", "null"]},
            "title": _OPTIONAL_TEXT,
            "attacker_input": _OPTIONAL_TEXT,
            "impact": _OPTIONAL_TEXT,
            "preconditions": {"type": ["array", "null"], "items": {"type": "string"}},
        },
    }

    def run(self, unit: Unit, flow: Flow, context: Sequence[Snippet] = ()) -> Hypothesis | None:
        """Ask once. None when vulnerable is false or the title is empty. Normalise cwe to the
        form "CWE-<number>" (accept "78", "cwe 78", "CWE-78: OS Command Injection"); "" if none."""
        parts = [
            "Is the flow below a real vulnerability in this code? Reply with the JSON object only.",
            describe_flow(flow),
            fence(unit),
        ]
        extra = fence_context(context)
        if extra:
            parts.append(extra)
        reply = self.ask("\n\n".join(parts))
        if reply.get("vulnerable") is not True:
            return None
        title = _text(reply.get("title"), _TITLE_CHARS)
        if not title:
            return None
        return Hypothesis(
            flow=flow,
            cwe=normalise_cwe(reply.get("cwe")),
            title=title,
            attacker_input=_text(reply.get("attacker_input"), _TEXT_CHARS),
            impact=_text(reply.get("impact"), _TEXT_CHARS),
            preconditions=_preconditions(reply.get("preconditions")),
        )
