"""Which lines a change touched, for reviewing pull requests."""
from __future__ import annotations

import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

from .gitrun import run_git
from .types import Finding, Unit

# repo-relative path of a file as it is AFTER the change -> its added or modified line ranges
# (1-based, inclusive, sorted, merged). Deleted files do not appear.
ChangedLines = dict[str, list[tuple[int, int]]]

_HUNK = re.compile(r"^@@ -(\d{1,10})(?:,(\d{1,10}))? \+(\d{1,10})(?:,(\d{1,10}))? @@")
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
_GIT_TIMEOUT = 120


def _unquote(text: str) -> str:
    """Decode a C-style quoted path as git writes it (`"a/caf\\303\\251"`); `text` starts with a quote."""
    out = bytearray()
    i = 1
    while i < len(text):
        ch = text[i]
        if ch == '"':
            break
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            octal = text[i + 1 : i + 4]
            if len(octal) == 3 and all(c in "01234567" for c in octal):
                out.append(int(octal, 8) & 0xFF)
                i += 4
                continue
            if nxt in _ESCAPES:
                out.append(_ESCAPES[nxt])
                i += 2
                continue
        out.extend(ch.encode("utf-8", "surrogateescape"))
        i += 1
    return out.decode("utf-8", "surrogateescape")


def _header_path(rest: str) -> str:
    """The path in a `---`/`+++` line after its marker, without quoting or a trailing tab and timestamp."""
    rest = rest.rstrip("\r")
    if rest.startswith('"'):
        return _unquote(rest)
    return rest.split("\t", 1)[0]


def _git_header_prefixed(rest: str) -> bool:
    """Whether a `diff --git` header (text after the marker) uses `a/` and `b/` prefixes."""
    return rest.startswith(("a/", '"a/')) and (" b/" in rest or ' "b/' in rest)


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort ranges and merge those that overlap or touch."""
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def parse_unified_diff(
    text: str, *, around_deletions: bool = False, removed: dict[str, list[tuple[int, str]]] | None = None
) -> ChangedLines:
    """Read a unified diff (`git diff` output) into ChangedLines.

    Count only "+" lines, by their line number in the new file. Handle: several files; several
    hunks; renames (use the new path); new files; deleted files (skip); the "No newline at end of
    file" marker line; binary files (skip); paths with spaces and quoted paths; `a/` `b/` prefixes present
    or absent. A pure deletion inside a file contributes nothing, unless `around_deletions` is
    set: then the new-file lines just before and just after each run of removed lines that got
    no replacement are counted too. Use that form to choose what to review, because deleting a
    validation check changes the code around the gap without adding a line.

    `removed`, when given, is filled with path -> (line, text) for every deleted line: its text
    (a trailing "\r" removed, as types.split_lines does), and the number of the new-file line it
    stood before.
    """
    raw: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None  # new path of the file being read; None while skipping it
    git_prefixed: bool | None = None  # from the `diff --git` header, when there is one
    old_path: str | None = None
    old_left = new_left = 0  # lines of the current hunk still to read, on each side
    new_no = 0  # line number in the new file of the next new-side line
    run_start = 0  # first line of the current run of "+" lines, 0 when not in a run
    gap = 0  # new-file line that follows removed lines not (yet) replaced by a "+" line, else 0

    def close_run() -> None:
        nonlocal run_start
        if run_start and current is not None:
            raw.setdefault(current, []).append((run_start, new_no - 1))
        run_start = 0

    def close_gap() -> None:
        nonlocal gap
        if gap and current is not None and around_deletions:
            raw.setdefault(current, []).append((max(1, gap - 1), gap))
        gap = 0

    for line in text.split("\n"):
        if old_left > 0 or new_left > 0:
            tag = line[:1]
            if tag == "\\":
                continue
            if tag == "+" and new_left > 0:
                gap = 0  # the removed lines were replaced; the "+" lines mark the spot
                if not run_start:
                    run_start = new_no
                new_no += 1
                new_left -= 1
                continue
            close_run()
            if tag == "-" and old_left > 0:
                gap = new_no
                old_left -= 1
                if removed is not None and current is not None:
                    removed.setdefault(current, []).append((new_no, line[1:].removesuffix("\r")))
                continue
            close_gap()
            if tag in (" ", "") and old_left > 0 and new_left > 0:
                old_left -= 1
                new_left -= 1
                new_no += 1
                continue
            old_left = new_left = 0  # malformed or truncated hunk: read this line as a header
        close_run()
        close_gap()
        if line.startswith("diff --git "):
            current, old_path = None, None
            git_prefixed = _git_header_prefixed(line[len("diff --git ") :])
        elif line.startswith("diff "):
            current, old_path, git_prefixed = None, None, None
        elif line.startswith("--- "):
            current = None
            old_path = _header_path(line[4:])
        elif line.startswith("+++ "):
            path = _header_path(line[4:])
            if path == "/dev/null" or not path:
                current = None
                continue
            if path.startswith("b/"):
                if git_prefixed is not None:
                    strip = git_prefixed
                else:
                    strip = old_path is None or old_path == "/dev/null" or old_path.startswith("a/")
                if strip:
                    path = path[2:]
            current = path or None
        elif line.startswith("@@ "):
            match = _HUNK.match(line)
            if match is None:
                continue
            new_left = int(match.group(4) or "1")
            new_no = int(match.group(3))
            if new_left and not new_no:
                new_left = 0
                continue  # new lines cannot start at line 0
            if not new_left:
                new_no += 1  # "+N,0" names the line BEFORE the removed lines
            old_left = int(match.group(2) or "1")
    close_run()
    close_gap()
    return {path: _merge(ranges) for path, ranges in raw.items()}


def _check_ref(ref: str) -> None:
    """Raise ValueError unless `ref` is safe to pass to git as a revision."""
    if not ref or ref.startswith("-"):
        raise ValueError(f"refusing git ref {ref!r}: empty or starts with '-'")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref):
        raise ValueError(f"refusing git ref {ref!r}: contains whitespace or control characters")


def git_diff(root: str | Path, base: str, head: str = "HEAD") -> str:
    """`git diff --unified=0 --no-color --no-ext-diff --no-renames --text base...head` run in `root`.

    Argument list, no shell, with a timeout, through araxy.gitrun (hostile repository config
    and attributes are switched off). Reject a base or head that starts with "-" or
    contains whitespace or control characters (ValueError), so a ref can never be read as an
    option. Raise RuntimeError with git's stderr when git fails.
    """
    _check_ref(base)
    _check_ref(head)
    args = [
        "diff",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--submodule=short",  # never diff inside a submodule: that runs git with its own config
        "--no-renames",  # a moved file is new code here: a rename must not hide its lines
        "--text",  # a checked-in .gitattributes ("*.py -diff") must not hide a file as "binary"
        "--no-relative",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        f"{base}...{head}",
        "--",
    ]
    try:
        proc = run_git(root, args, timeout=_GIT_TIMEOUT, config=("core.quotePath=true",))
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"git diff timed out after {_GIT_TIMEOUT}s") from exc
    except OSError as exc:
        raise RuntimeError(f"could not run git: {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git diff failed: {stderr}")
    return proc.stdout.decode("utf-8", "replace")


def _touches(start: int, end: int, ranges: Sequence[tuple[int, int]]) -> bool:
    """Whether lines start..end (either order) overlap any of the ranges."""
    lo, hi = min(start, end), max(start, end)
    return any(r_start <= hi and lo <= r_end for r_start, r_end in ranges)


def units_touching(units: Sequence[Unit], changed: ChangedLines) -> list[Unit]:
    """The units that overlap at least one changed line, in their original order.

    A changed range that falls in no unit (a deleted line between blank lines, which the
    chunker trims away) selects the nearest unit on each side instead, so a deletion at a unit
    boundary is still reviewed.
    """
    chosen: set[int] = set()
    by_file: dict[str, list[int]] = {}
    for index, unit in enumerate(units):
        by_file.setdefault(unit.file, []).append(index)
    for path, ranges in changed.items():
        indexes = by_file.get(path, [])
        for start, end in ranges:
            hit = [i for i in indexes if _touches(units[i].start_line, units[i].end_line, ((start, end),))]
            if hit:
                chosen.update(hit)
                continue
            before = [i for i in indexes if units[i].end_line < start]
            after = [i for i in indexes if units[i].start_line > end]
            if before:
                chosen.add(max(before, key=lambda i: units[i].end_line))
            if after:
                chosen.add(min(after, key=lambda i: units[i].start_line))
    return [unit for index, unit in enumerate(units) if index in chosen]


def mark_introduced(findings: Sequence[Finding], changed: ChangedLines) -> None:
    """Set each finding's `introduced_by_change`, in place.

    True when the change touched the flaw: the finding's own line range, any of its evidence
    lines, or any line of its flow (from the entry point to the sink, `flow_line..flow_end_line`
    of `flow_file`) falls on a changed line of that file; False otherwise. The flow span is what
    catches a change that arms an old sink: new attacker input a line above it, or a check
    removed in between (pass ChangedLines parsed with `around_deletions=True` for the latter).
    """
    for finding in findings:
        hit = _touches(finding.line, finding.end_line, changed.get(finding.file, ()))
        if not hit:
            hit = any(_touches(e.line, e.line, changed.get(e.file, ())) for e in finding.evidence)
        if not hit and finding.flow_file and finding.flow_line > 0:
            end = max(finding.flow_line, finding.flow_end_line)
            hit = _touches(finding.flow_line, end, changed.get(finding.flow_file, ()))
        if not hit:
            hit = any(_touches(start, end, changed.get(path, ())) for path, start, end in finding.hop_spans)
        finding.introduced_by_change = hit
