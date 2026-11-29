"""What a scan is allowed to touch.

Araxy only ever reads files inside a root the operator named. It never executes the code it
reviews and never contacts a system under test. This module is the single place that enforces
the first rule, so a symlink or a crafted path in a diff cannot walk out of the root.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath


class ScopeError(Exception):
    """A path is outside what this scan may read."""


class Scope:
    """The root directory of a scan.

    `Scope(root)` resolves the root (it must exist and be a directory, else ScopeError).
    """

    def __init__(self, root: str | Path):
        text = os.fspath(root)
        if not text or "\x00" in text:
            raise ScopeError(f"not a usable directory: {text!r}")
        try:
            resolved = Path(text).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ScopeError(f"no such directory: {text}") from exc
        if not resolved.is_dir():
            raise ScopeError(f"not a directory: {text}")
        self._root = resolved

    @property
    def root(self) -> Path:
        return self._root

    def _inside(self, real: Path) -> bool:
        return real == self._root or self._root in real.parents

    def resolve(self, relative: str | Path) -> Path:
        """The real path of `relative` under the root.

        Raise ScopeError if it is absolute, contains "..", or resolves (through symlinks)
        to somewhere outside the root. The file need not exist.
        """
        text = os.fspath(relative)
        if "\x00" in text:
            raise ScopeError(f"refusing path with a NUL byte: {text!r}")
        posix, windows = PurePosixPath(text), PureWindowsPath(text)
        # A drive-relative path ("C:x") escapes the root on Windows only; on POSIX "a:b.py" is a plain file name.
        drive = os.name == "nt" and windows.drive
        if posix.is_absolute() or windows.is_absolute() or drive or text.startswith(("/", "\\")):
            raise ScopeError(f"refusing absolute path: {text}")
        if ".." in posix.parts or ".." in windows.parts:
            raise ScopeError(f"refusing path containing '..': {text}")
        try:
            real = (self._root / text).resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ScopeError(f"cannot resolve {text}: {exc}") from exc
        if not self._inside(real):
            raise ScopeError(f"path resolves outside the scan root: {text}")
        return real

    def contains(self, path: str | Path) -> bool:
        """True when the real path of `path` (absolute, or relative to the root) is inside the root."""
        text = os.fspath(path)
        if "\x00" in text:
            return False
        candidate = Path(text)
        if not candidate.is_absolute():
            candidate = self._root / candidate
        try:
            return self._inside(candidate.resolve(strict=False))
        except (OSError, RuntimeError):
            return False

    def relative(self, path: str | Path) -> str:
        """The repo-relative, forward-slash form of a path inside the root; ScopeError if outside."""
        text = os.fspath(path)
        if "\x00" in text:
            raise ScopeError(f"refusing path with a NUL byte: {text!r}")
        candidate = Path(text)
        if not candidate.is_absolute():
            candidate = self._root / candidate
        try:
            real = candidate.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ScopeError(f"cannot resolve {text}: {exc}") from exc
        if not self._inside(real):
            raise ScopeError(f"path is outside the scan root: {text}")
        return real.relative_to(self._root).as_posix() if real != self._root else "."

    def read_text(self, relative: str | Path, *, max_bytes: int = 400_000) -> str:
        """Read a file inside the scope as UTF-8 (errors="replace").

        ScopeError if outside, if it is not a regular file, or if it is larger than max_bytes.
        """
        real = self.resolve(relative)
        try:
            info = real.stat()
        except OSError as exc:
            raise ScopeError(f"cannot read {os.fspath(relative)}: {exc.strerror or exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise ScopeError(f"not a regular file: {os.fspath(relative)}")
        if info.st_size > max_bytes:
            raise ScopeError(f"file larger than {max_bytes} bytes: {os.fspath(relative)}")
        try:
            with open(real, "rb") as handle:
                data = handle.read(max_bytes + 1)
        except OSError as exc:
            raise ScopeError(f"cannot read {os.fspath(relative)}: {exc.strerror or exc}") from exc
        if len(data) > max_bytes:
            raise ScopeError(f"file larger than {max_bytes} bytes: {os.fspath(relative)}")
        return data.decode("utf-8", errors="replace")
