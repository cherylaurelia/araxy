"""Finding the source files worth reviewing in a directory. STUB."""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path

from .types import SourceFile

# extension (lower case, with dot) -> language name. Cover at least: python, javascript,
# typescript, go, rust, c, cpp, java, kotlin, ruby, php, csharp, swift, scala, shell.
LANGUAGES: dict[str, str] = {}


def detect_language(path: str | Path) -> str | None:
    """The language of a file by its extension, or None if Araxy does not review that kind."""
    raise NotImplementedError


def iter_source_files(
    root: str | Path,
    *,
    include: Sequence[str] = (),
    exclude: Sequence[str] = (),
    max_bytes: int = 400_000,
) -> Iterator[SourceFile]:
    """Yield the reviewable source files under `root`, in sorted path order.

    - If root is inside a git work tree, list files with `git ls-files -co --exclude-standard`
      (so .gitignore is honoured); otherwise walk the directory. Run git with an argument list,
      never a shell string, and with a timeout.
    - Skip: unknown languages; files over max_bytes; binary files (a NUL byte in the first 8 KB);
      symlinks; anything resolving outside root (use araxy.scope.Scope); vendored and generated
      code (node_modules, vendor, third_party, dist, build, .venv, venv, __pycache__, .git,
      *.min.js, *_pb2.py, *.pb.go, *.generated.*, lock files); files whose first lines say
      "generated" and "do not edit" (case-insensitive, within the first 5 lines).
    - Test code is kept (bugs in tests are rarely interesting, but that is the caller's call).
    - `include` / `exclude` are glob patterns matched against the repo-relative path with
      fnmatch; exclude wins. Empty include means everything.
    - Paths in the result are repo-relative with forward slashes. Decode as UTF-8, errors="replace".
    """
    raise NotImplementedError
