"""Finding the source files worth reviewing in a directory."""
from __future__ import annotations

import codecs
import os
import re
import subprocess
from collections.abc import Collection, Iterator, Sequence
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from .gitrun import run_git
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
    suffix = PurePosixPath(os.fspath(path)).suffix.lower()
    return LANGUAGES.get(suffix)


def _git_files(root: Path) -> list[str] | None:
    """Repo-relative paths from `git ls-files`, or None when root is not in a git work tree."""
    try:
        proc = run_git(
            root,
            ["ls-files", "-co", "--exclude-standard", "-z"],
            timeout=_GIT_TIMEOUT,
            config=("core.quotePath=false",),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return [os.fsdecode(p) for p in proc.stdout.split(b"\0") if p]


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
    force: Collection[str] = (),
    skipped: dict[str, str] | None = None,
    also: Collection[str] = (),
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
    - `force` names paths that are reviewed even if they look vendored or generated. PR mode
      passes the files a change touched: whoever wrote the change also chose its file names and
      header comments, so those must not be able to switch the review off.
    - `also` names paths that are yielded even when their kind is unknown (language "text"),
      lock files excepted. The bug review passes the changed files: a wrong translation or a bad
      config value is a defect too.
    - `skipped`, when given, is filled with path -> reason for every file of a known language
      that was listed but not yielded, other than by `include` / `exclude`.
    - Paths in the result are repo-relative with forward slashes. Decode as UTF-8, errors="replace".
    """
    scope = Scope(root)
    listed = _git_files(scope.root)
    candidates = listed if listed is not None else _walk_files(scope.root)
    forced = set(force)
    any_language = set(also)

    def skip(rel: str, reason: str) -> None:
        if skipped is not None:
            skipped[rel] = reason

    for rel in sorted(set(candidates)):
        if os.sep != "/":
            rel = rel.replace(os.sep, "/")
        language = detect_language(rel)
        if language is None and rel in any_language and PurePosixPath(rel).name.lower() not in _LOCK_FILES:
            language = "text"  # a changed file of a kind Araxy has no boundaries for: fixed windows
        if language is None or not _selected(rel, include, exclude):
            continue
        if rel not in forced and _is_vendored(rel):
            skip(rel, "vendored or generated path")
            continue
        try:
            real = scope.resolve(rel)
        except ScopeError:
            skip(rel, "resolves outside the scan root")
            continue
        if any(part.is_symlink() for part in _chain(scope.root, rel)):
            skip(rel, "symbolic link")
            continue
        try:
            text = scope.read_text(rel, max_bytes=max_bytes)
            with open(real, "rb") as handle:
                probe = handle.read(_BINARY_PROBE)
        except ScopeError as exc:
            skip(rel, "too large" if "larger than" in str(exc) else "not a readable regular file")
            continue
        except OSError:
            skip(rel, "not a readable regular file")
            continue
        if b"\x00" in probe:
            skip(rel, "binary content")
            continue
        if language == "python" and (problem := _declared_encoding_problem(probe)):
            skip(rel, problem)
            continue
        if rel not in forced and _says_generated(text):
            skip(rel, "marked as generated")
            continue
        yield SourceFile(path=rel, language=language, text=text)


# Encodings in which every ASCII byte means itself and no byte changes the meaning of the next:
# Araxy reads files as UTF-8, and under these the code reads the same way.
_SAFE_ENCODINGS = {"utf-8", "utf-8-sig", "ascii", "latin-1"}
_CODING = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")  # PEP 263


def _declared_encoding_problem(head: bytes) -> str | None:
    """Why a Python file's coding declaration (PEP 263) must stop its review, or None.

    CPython decodes a source file with the codec its first two lines name. Under utf-7 or
    unicode_escape, text Araxy shows as part of a comment decodes to a new line of live code,
    so such a file is not reviewed and, in PR mode, the run says so.
    """
    lines = head.split(b"\n", 2)[:2]
    cookie = next((m for m in (_CODING.match(line) for line in lines) if m), None)
    if cookie is None:
        return None
    try:
        name = codecs.lookup(cookie.group(1).decode("ascii")).name
    except (LookupError, UnicodeDecodeError):
        return "declares a source encoding Python does not know"
    if name in _SAFE_ENCODINGS or name.startswith(("iso8859-", "cp125")):
        return None
    return f"declares source encoding {name}, which changes how the code reads"


def _chain(root: Path, rel: str) -> Iterator[Path]:
    """Every path from root down to root/rel, so a symlink at any level can be refused."""
    current = root
    for part in rel.split("/"):
        current = current / part
        yield current
