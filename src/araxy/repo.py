"""Finding the source files worth reviewing in a directory."""
from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator, Sequence
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from .scope import Scope, ScopeError
from .types import SourceFile

# extension (lower case, with dot) -> language name. Cover at least: python, javascript,
# typescript, go, rust, c, cpp, java, kotlin, ruby, php, csharp, swift, scala, shell.
LANGUAGES: dict[str, str] = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".c++": "cpp", ".hh": "cpp", ".hpp": "cpp", ".hxx": "cpp",
    ".java": "java",
    ".kt": "kotlin", ".kts": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".swift": "swift",
    ".scala": "scala", ".sc": "scala",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell",
}

_SKIP_DIRS = frozenset(
    {"node_modules", "vendor", "third_party", "dist", "build", ".venv", "venv", "__pycache__", ".git"}
)
_SKIP_GLOBS = ("*.min.js", "*_pb2.py", "*.pb.go", "*.generated.*")
_LOCK_FILES = frozenset(
    {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock",
     "gemfile.lock", "composer.lock", "go.sum", "uv.lock"}
)
_GIT_TIMEOUT = 60
_BINARY_PROBE = 8192


def detect_language(path: str | Path) -> str | None:
    """The language of a file by its extension, or None if Araxy does not review that kind."""
    suffix = PurePosixPath(os.fspath(path).replace("\\", "/")).suffix.lower()
    return LANGUAGES.get(suffix)


def _git_files(root: Path) -> list[str] | None:
    """Repo-relative paths from `git ls-files`, or None when root is not in a git work tree."""
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false",
             "ls-files", "-co", "--exclude-standard", "-z"],
            cwd=str(root),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return [p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p]


def _walk_files(root: Path) -> list[str]:
    """Repo-relative paths of every file under root, without following symlinked directories."""
    found: list[str] = []
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        base = Path(current).relative_to(root)
        found.extend((base / name).as_posix() for name in names)
    return found


def _is_vendored(rel: str) -> bool:
    parts = rel.split("/")
    if any(part in _SKIP_DIRS for part in parts[:-1]):
        return True
    name = parts[-1].lower()
    return name in _LOCK_FILES or name.endswith(".lock") or any(fnmatchcase(name, g) for g in _SKIP_GLOBS)


def _selected(rel: str, include: Sequence[str], exclude: Sequence[str]) -> bool:
    if any(fnmatchcase(rel, pattern) for pattern in exclude):
        return False
    return not include or any(fnmatchcase(rel, pattern) for pattern in include)


def _says_generated(text: str) -> bool:
    head = "\n".join(text.splitlines()[:5]).lower()
    return "generated" in head and "do not edit" in head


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
    scope = Scope(root)
    listed = _git_files(scope.root)
    candidates = listed if listed is not None else _walk_files(scope.root)
    for rel in sorted(set(candidates)):
        rel = rel.replace("\\", "/")
        language = detect_language(rel)
        if language is None or _is_vendored(rel) or not _selected(rel, include, exclude):
            continue
        try:
            real = scope.resolve(rel)
        except ScopeError:
            continue
        if any(part.is_symlink() for part in _chain(scope.root, rel)):
            continue
        try:
            text = scope.read_text(rel, max_bytes=max_bytes)
            with open(real, "rb") as handle:
                probe = handle.read(_BINARY_PROBE)
        except (ScopeError, OSError):
            continue
        if b"\x00" in probe or _says_generated(text):
            continue
        yield SourceFile(path=rel, language=language, text=text)


def _chain(root: Path, rel: str) -> Iterator[Path]:
    """Every path from root down to root/rel, so a symlink at any level can be refused."""
    current = root
    for part in rel.split("/"):
        current = current / part
        yield current
