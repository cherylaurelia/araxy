"""What a scan is allowed to touch. STUB.

Araxy only ever reads files inside a root the operator named. It never executes the code it
reviews and never contacts a system under test. This module is the single place that enforces
the first rule, so a symlink or a crafted path in a diff cannot walk out of the root.
"""
from __future__ import annotations

from pathlib import Path


class ScopeError(Exception):
    """A path is outside what this scan may read."""


class Scope:
    """The root directory of a scan.

    `Scope(root)` resolves the root (it must exist and be a directory, else ScopeError).
    """

    def __init__(self, root: str | Path):
        raise NotImplementedError

    @property
    def root(self) -> Path:
        raise NotImplementedError

    def resolve(self, relative: str | Path) -> Path:
        """The real path of `relative` under the root.

        Raise ScopeError if it is absolute, contains "..", or resolves (through symlinks)
        to somewhere outside the root. The file need not exist.
        """
        raise NotImplementedError

    def contains(self, path: str | Path) -> bool:
        """True when the real path of `path` (absolute, or relative to the root) is inside the root."""
        raise NotImplementedError

    def relative(self, path: str | Path) -> str:
        """The repo-relative, forward-slash form of a path inside the root; ScopeError if outside."""
        raise NotImplementedError

    def read_text(self, relative: str | Path, *, max_bytes: int = 400_000) -> str:
        """Read a file inside the scope as UTF-8 (errors="replace").

        ScopeError if outside, if it is not a regular file, or if it is larger than max_bytes.
        """
        raise NotImplementedError
