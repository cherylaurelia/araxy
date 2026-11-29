"""Looking up where a function or type is defined, so an agent can follow a call out of its unit."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass

from .chunker import _RUBY_ENDLESS, _RUBY_ONE_LINE, _strip_ruby_comment
from .types import Snippet, SourceFile

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*\Z")
_LAST_IDENT = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\(\s*\))?\s*\Z")
_MAX_LINE = 400  # longer lines are skipped: minified or generated, and slow to match

_N = r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
_PY = [re.compile(rf"^\s*(?:async\s+)?(?:def|class)\s+{_N}\s*[(:\[]")]
_RUBY = [
    re.compile(rf"^\s*def\s+(?:self\.)?{_N}"),
    re.compile(rf"^\s*(?:class|module)\s+{_N}\b"),
]
_SHELL_CALL = re.compile(rf"^\s*{_N}\s*\(\s*\)\s*\{{?")
_SHELL = [re.compile(rf"^\s*function\s+{_N}"), _SHELL_CALL]
# A method `name(params) {`: the parentheses balance before the `{`. A call that ends in a
# callback, `connect(opts, function(err) {`, does not. One level of nesting is allowed in the
# parameters. No run of text can hold a paren, so the closing one is unique and matching is linear.
_JS_METHOD = re.compile(
    rf"^\s*(?:(?:public|private|protected|static|async|readonly|override|get|set)\s+)*{_N}\s*"
    rf"\([^;()]*(?:\([^;()]*\)[^;()]*)*\)\s*(?::[^{{;]+)?\{{\s*$"
)
_JS = [
    re.compile(rf"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*{_N}\s*[(<]"),
    re.compile(rf"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:class|interface|enum)\s+{_N}\b"),
    re.compile(rf"^\s*(?:export\s+)?type\s+{_N}\s*(?:<[^=]*>)?\s*="),
    re.compile(rf"^\s*(?:export\s+)?(?:const|let|var)\s+{_N}\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"),
    _JS_METHOD,
]
_GO = [
    re.compile(rf"^func\s+(?:\([^)]*\)\s*)?{_N}\s*[(\[]"),
    re.compile(rf"^\s*type\s+{_N}\s+(?:struct|interface)\b"),
    re.compile(rf"^\s*type\s+{_N}\s+=?\s*[A-Za-z\[*]"),
]
_RUST = [
    re.compile(rf"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+{_N}\b"),
    re.compile(rf"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|union|type)\s+{_N}\b"),
    re.compile(r"^\s*macro_rules!\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)"),
]
_C_FUNC = re.compile(
    rf"^\s*(?!(?:if|for|while|switch|return|else|do|sizeof|case|new|delete|throw)\b)"
    rf"(?:[A-Za-z_][\w:<>,*&\s\[\]]*?[\s*&](?:[A-Za-z_]\w*::)*|(?:[A-Za-z_]\w*::)+)~?{_N}\s*\([^;]*\)\s*"
    rf"(?:const\s*)?(?:noexcept\s*)?(?:override\s*)?(?:->\s*[^{{;]+)?(?:\{{.*)?$"
)
_C_LIKE = [
    re.compile(rf"^\s*#\s*define\s+{_N}\("),
    re.compile(rf"^\s*(?:typedef\s+)?(?:struct|union|enum(?:\s+class)?|class)\s+{_N}\s*(?:[:{{]|$|final\b)"),
    # The name is the whole identifier before the first ';'. Only an identifier's first character
    # may start the name and it is taken atomically, so a long line fails in linear time.
    re.compile(rf"^\s*typedef\s++[^;]*?(?<![A-Za-z0-9_$])(?>{_N})\s*+;"),
    re.compile(rf"^\s*using\s+{_N}\s*="),
    _C_FUNC,
]
_JVM = [
    re.compile(
        rf"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|internal|static|final|abstract|sealed|"
        rf"open|data|inner|partial|virtual|override|async|unsafe|extern|synchronized|native|readonly|new)\s+)*"
        rf"(?:class|interface|enum|struct|record|object|trait)\s+{_N}\b"
    ),
    re.compile(rf"^\s*(?:(?:public|private|protected|internal|override|open|inline|suspend|private)\s+)*fun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?{_N}\s*\("),
    re.compile(rf"^\s*(?:(?:public|private|protected|override|final|implicit|lazy)\s+)*def\s+{_N}\b"),
    re.compile(rf"^\s*(?:(?:public|private|protected|internal|static|override|final|open|mutating)\s+)*func\s+{_N}\s*[(<]"),
]
# Java and C# declare a method as `Type name(`. Kotlin, Scala and Swift have a keyword for it,
# and for them `return compute(2)` would read as a type and a name.
_TYPED_METHOD = [
    # One modifier, then the type (which may hold more modifiers and spaces) ending in a
    # non-space, then the name. No two whitespace quantifiers can share a run of spaces, so a
    # line of spaces fails in linear time, not cubic.
    re.compile(
        rf"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:public|private|protected|internal|static|final|abstract|"
        rf"virtual|override|async|unsafe|extern|synchronized|native|sealed|new)\s++"
        rf"[\w<>\[\],.?\s]*?[\w<>\[\],.?]\s++{_N}\s*+\([^;]*$"
    ),
    re.compile(rf"^\s*[\w<>\[\],.?]+\s+{_N}\s*\([^;=]*\)\s*+(?:throws\s[\w.,\s]++)?\{{?\s*$"),
]
_PHP = [
    re.compile(rf"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?{_N}\s*\("),
    re.compile(rf"^\s*(?:(?:final|abstract)\s+)*(?:class|interface|trait|enum)\s+{_N}\b"),
]

_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "python": _PY,
    "ruby": _RUBY,
    "shell": _SHELL,
    "javascript": _JS,
    "typescript": _JS,
    "go": _GO,
    "rust": _RUST,
    "c": _C_LIKE,
    "cpp": _C_LIKE,
    "java": _JVM + _TYPED_METHOD,
    "kotlin": _JVM,
    "csharp": _JVM + _TYPED_METHOD,
    "scala": _JVM,
    "swift": _JVM,
    "php": _PHP,
}
_NOT_NAMES = frozenset({"if", "for", "while", "switch", "return", "catch", "function", "else", "new", "sizeof"})
_BY_SHAPE = frozenset({_SHELL_CALL, _JS_METHOD, _C_FUNC, *_TYPED_METHOD})


@dataclass(frozen=True)
class _Definition:
    name: str
    file: str
    line: int  # 0-based index of the definition line


# The text before a C/C++ function's `(`: types and qualifiers, then the name.
_C_HEAD = re.compile(r"[\w\s*&:<>,~]*(?<!\w)(?P<name>[A-Za-z_]\w*)\s*\Z")
_C_BODY = re.compile(r"\s*(?:(?:const|noexcept|override|final)\s*)*\{")
_C_WRAP_LINES = 8  # how far a signature may wrap


def _c_signature(lines: list[str], i: int) -> str:
    """The name of a column-0 C/C++ function whose name sits alone on a line (return type on the
    line above) or whose parameter list wraps, else "". It must be followed by a `{` body."""
    line = lines[i]
    open_at = line.find("(")
    if open_at < 1 or not (line[0].isalpha() or line[0] == "_") or ";" in line:
        return ""
    head = _C_HEAD.fullmatch(line, 0, open_at)
    if head is None or head.group("name") in _NOT_NAMES:
        return ""
    text = " ".join(lines[i : i + _C_WRAP_LINES])
    depth = 0
    for k in range(open_at, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return head.group("name") if _C_BODY.match(text, k + 1) else ""
        elif text[k] == ";":
            return ""
    return ""


def _python_brackets(line: str, quote: str) -> tuple[int, str]:
    """(opened minus closed brackets in the code of `line`, the triple quote still open at its end).

    Strings and comments are not code. `quote` is the triple quote open at the start of `line`.
    """
    delta = 0
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 1
            elif line.startswith(quote, i):
                i += len(quote) - 1
                quote = ""
        elif ch == "#":
            break
        elif ch in "\"'":
            quote = ch * 3 if line.startswith(ch * 3, i) else ch
            i += len(quote) - 1
        else:
            delta += (ch in "([{") - (ch in ")]}")
        i += 1
    return delta, quote if len(quote) == 3 else ""


def _python_end(lines: list[str], start: int) -> int:
    """The last line of the indented block that starts at `start` (0-based)."""
    indent = len(lines[start]) - len(lines[start].lstrip())
    end = start
    depth = 0
    quote = ""
    for i in range(start, len(lines)):
        line = lines[i]
        stripped = line.strip()
        if i > start and stripped and depth == 0:
            if len(line) - len(line.lstrip()) <= indent and not stripped.startswith(("#", ")", "]", "}")):
                break
        if stripped:
            end = i
        delta, quote = _python_brackets(line, quote)
        depth = max(0, depth + delta)
    return end


def _ruby_end(lines: list[str], start: int) -> int:
    """The `end` at the same indentation as the definition, or the definition line."""
    code = _strip_ruby_comment(lines[start]).strip()
    if _RUBY_ONE_LINE.search(code) or _RUBY_ENDLESS.match(code):
        return start
    indent = len(lines[start]) - len(lines[start].lstrip())
    for i in range(start + 1, len(lines)):
        stripped = lines[i].strip()
        if stripped == "end" or stripped.startswith("end ") or stripped.startswith("end#"):
            if len(lines[i]) - len(lines[i].lstrip()) == indent:
                return i
    return start


def _brace_end(lines: list[str], start: int, limit: int, lifetimes: bool = False) -> int:
    """Where the braces opened at or after `start` balance, ignoring strings and comments roughly."""
    depth = 0
    parens = 0  # inside the signature's (...), `{}` is a default value or a type, not the body
    opened = False
    in_block = False
    for i in range(start, min(len(lines), start + limit)):
        line = lines[i]
        j = 0
        quote = ""
        while j < len(line):
            ch = line[j]
            if in_block:
                if line.startswith("*/", j):
                    in_block = False
                    j += 1
            elif quote:
                if ch == "\\":
                    j += 1
                elif ch == quote:
                    quote = ""
            elif line.startswith("//", j) or ch == "#" and not opened and i > start:
                break
            elif line.startswith("/*", j):
                in_block = True
                j += 1
            elif ch in "\"'`":
                if ch != "'" or not lifetimes or line[j + 1 : j + 2] == "\\" or line[j + 2 : j + 3] == "'":
                    quote = ch
            elif ch in "()" and not opened:
                parens = max(0, parens + (1 if ch == "(" else -1))
            elif ch == "{" and (opened or not parens or line[:j].rstrip().endswith((")", "=>"))):
                depth += 1
                opened = True
            elif ch == "}" and (opened or not parens):
                depth -= 1
                if opened and depth <= 0:
                    return i
            elif ch == ";" and not opened:
                return i
            j += 1
        if not opened and i > start + 3:
            return start
    return min(len(lines), start + limit) - 1


class SymbolIndex:
    """A regex-built index of definitions across the files of a scan. No third-party parser.

    Index, per language, definitions of functions, methods, classes, structs, enums, traits,
    interfaces, type aliases and C macros (`#define NAME(`). Calls and uses are not definitions.
    """

    def __init__(self, files: Iterable[SourceFile]):
        self._lines: dict[str, list[str]] = {}
        self._languages: dict[str, str] = {}
        self._defs: dict[str, list[_Definition]] = {}
        self._count = 0
        for source in files:
            lines = source.lines
            self._lines[source.path] = lines
            language = source.language.strip().lower()
            self._languages[source.path] = language
            patterns = _PATTERNS.get(language, ())
            continued = False
            for index, line in enumerate(lines):
                inside_macro = continued
                continued = language in ("c", "cpp") and line.rstrip().endswith("\\")
                if inside_macro or len(line) > _MAX_LINE:
                    continue
                name = _match(patterns, line)
                if not name and language in ("c", "cpp"):
                    name = _c_signature(lines, index)
                if name:
                    self._defs.setdefault(name, []).append(_Definition(name, source.path, index))
                    self._count += 1

    def lookup(self, name: str, *, limit: int = 3, context_lines: int = 60, prefer_file: str = "") -> list[Snippet]:
        """Definitions of `name`, best first, at most `limit`.

        `name` may be qualified ("pkg.Func", "Class::method", "obj->fn", "self.helper"): match on
        the last identifier. Each Snippet starts at the definition line and runs to the end of
        the definition (balanced braces, or the indented block for Python), capped at
        context_lines. Prefer definitions in `prefer_file`, then in the same directory. Unknown
        names and names that are not identifiers return [].
        """
        if not isinstance(name, str) or limit < 1 or context_lines < 1 or len(name) > 400:
            return []
        match = _LAST_IDENT.search(name.strip())
        if match is None:
            return []
        ident = match.group(1)
        if not _IDENT.match(ident):
            return []
        prefix = name.strip()[: match.start(1)]
        if prefix and not re.fullmatch(r"(?:[A-Za-z_$][\w$]*\s*(?:\.|::|->)\s*)+", prefix):
            return []
        prefer_dir = posixpath.dirname(prefer_file)

        def rank(d: _Definition) -> tuple[int, str, int]:
            if prefer_file and d.file == prefer_file:
                tier = 0
            elif prefer_file and posixpath.dirname(d.file) == prefer_dir:
                tier = 1
            else:
                tier = 2
            return (tier, d.file, d.line)

        found = sorted(self._defs.get(ident, ()), key=rank)[:limit]
        return [self._snippet(d, context_lines) for d in found]

    def _snippet(self, d: _Definition, context_lines: int) -> Snippet:
        lines = self._lines[d.file]
        language = self._languages[d.file]
        if language == "python":
            end = _python_end(lines, d.line)
        elif language == "ruby":
            end = _ruby_end(lines, d.line)
        elif lines[d.line].lstrip().startswith("#") and language in ("c", "cpp"):
            end = d.line
            while end + 1 < len(lines) and lines[end].rstrip().endswith("\\"):
                end += 1
        else:
            end = _brace_end(lines, d.line, context_lines, language == "rust")
        end = max(d.line, min(end, d.line + context_lines - 1, len(lines) - 1))
        return Snippet(
            file=d.file,
            start_line=d.line + 1,
            end_line=end + 1,
            text="\n".join(lines[d.line : end + 1]),
            symbol=d.name,
        )

    def __len__(self) -> int:
        """How many definitions are indexed."""
        return self._count


def _match(patterns: Iterable[re.Pattern[str]], line: str) -> str:
    """The defined name on this line, or "" when it defines nothing."""
    for pattern in patterns:
        m = pattern.match(line)
        if m is None:
            continue
        name = m.group("name")
        if name and (pattern not in _BY_SHAPE or name not in _NOT_NAMES):
            return name
    return ""
