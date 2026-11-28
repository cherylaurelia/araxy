"""Which lines a change touched, for reviewing pull requests. STUB."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from .types import Finding, Unit

# repo-relative path of a file as it is AFTER the change -> its added or modified line ranges
# (1-based, inclusive, sorted, merged). Deleted files do not appear.
ChangedLines = dict[str, list[tuple[int, int]]]


def parse_unified_diff(text: str) -> ChangedLines:
    """Read a unified diff (`git diff` output) into ChangedLines.

    Count only "+" lines, by their line number in the new file. Handle: several files; several
    hunks; renames (use the new path); new files; deleted files (skip); the "No newline at end of
    file" marker line; binary files (skip); paths with spaces and quoted paths; `a/` `b/` prefixes present
    or absent. A pure deletion inside a file contributes nothing.
    """
    raise NotImplementedError


def git_diff(root: str | Path, base: str, head: str = "HEAD") -> str:
    """`git diff --unified=0 --no-color --no-ext-diff base...head` run in `root`.

    Argument list, no shell, with a timeout. Reject a base or head that starts with "-" or
    contains whitespace or control characters (ValueError), so a ref can never be read as an
    option. Raise RuntimeError with git's stderr when git fails.
    """
    raise NotImplementedError


def units_touching(units: Sequence[Unit], changed: ChangedLines) -> list[Unit]:
    """The units that overlap at least one changed line, in their original order."""
    raise NotImplementedError


def mark_introduced(findings: Sequence[Finding], changed: ChangedLines) -> None:
    """Set each finding's `introduced_by_change`, in place.

    True when the finding's own line range, or any of its evidence lines, falls on a changed
    line of that file; False otherwise.
    """
    raise NotImplementedError
