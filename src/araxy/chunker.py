"""Cutting a file into units an agent can hold in its head.

Boundaries come from light per-language lexing (strings, comments, brackets, indentation), never
from a third-party parser and never from running the code. Line indexes are 0-based inside this
module; the Units it returns use 1-based inclusive line numbers like the rest of Araxy.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable
from dataclasses import dataclass

from .types import SourceFile, Unit, split_lines

_BRACE_LANGUAGES = frozenset(
    {"c", "cpp", "go", "rust", "java", "kotlin", "javascript", "typescript", "csharp", "php", "swift", "scala"}
)
_ALIASES = {
    "py": "python", "python3": "python", "rb": "ruby", "js": "javascript", "jsx": "javascript",
    "mjs": "javascript", "cjs": "javascript", "node": "javascript", "ts": "typescript",
    "tsx": "typescript", "c++": "cpp", "cxx": "cpp", "cc": "cpp", "hpp": "cpp", "h": "c",
    "c#": "csharp", "cs": "csharp", "rs": "rust", "golang": "go", "kt": "kotlin", "kts": "kotlin",
}
_MAX_NESTING = 8  # how many containers deep (namespace > class > inner class...) cutting may descend
# The longest a unit's text may be. Without it one 300 KB line makes one unit, and a model server
# that cuts long prompts short could return a clean answer for code it never read.
_MAX_UNIT_CHARS = 24_000


@dataclass(frozen=True)
class _Block:
    """A definition: lines start..end (attached comments and decorators included).

    `inner` is (first, last, level) of a container's members (class, impl, namespace...), which
    is where to look for smaller definitions when the container is too big for one Unit.
    """

    start: int
    end: int
    name: str
    inner: tuple[int, int, int] | None = None


# finder(lo, hi, level) -> the definitions at nesting `level` inside lines lo..hi, in order
_Finder = Callable[[int, int, int], list[_Block]]


def chunk_file(
    source: SourceFile, *, max_lines: int = 160, overlap: int = 12, max_chars: int = _MAX_UNIT_CHARS
) -> list[Unit]:
    """Split a file into Units covering every non-blank line, in order.

    Prefer to cut at top-level definition boundaries, using per-language heuristics and no
    third-party parser:
    - Python: `def` / `async def` / `class` at column 0 (keep decorators and the comment block
      directly above with the definition).
    - Brace languages (c, cpp, go, rust, java, kotlin, javascript, typescript, csharp, php,
      swift, scala): a definition starts at a line with no indentation that begins a function,
      method, class, struct, impl or similar, and ends where its braces balance (ignore braces
      inside strings and comments as best you can).
    - Ruby: `def` / `class` / `module` ... matching `end` at the same indentation.
    - Anything else, or when no boundary is found: fixed windows.
    Rules: a Unit never exceeds max_lines; a definition longer than that is split into windows
    of max_lines that overlap by `overlap` lines. Consecutive small definitions are packed into
    one Unit up to max_lines. Leading imports/includes/globals form a preamble that is packed
    with what follows. `name` is the first definition's identifier when the Unit holds
    definitions, else "". `text` is the exact source lines start_line..end_line joined with
    "\n". An empty or whitespace-only file yields [].

    A container (class, impl, namespace, module...) longer than max_lines is cut at its
    members' boundaries first; only members that are still too long are windowed. `overlap` is
    capped at max_lines - 1 so windows always advance.

    No Unit's text is longer than max_chars: a span over it is cut between lines, and a line
    longer than max_chars on its own is cut into windows of max_chars that overlap by an eighth,
    each a Unit of that one line whose text is part of the line. Raises ValueError if
    max_lines < 1, max_chars < 1 or overlap < 0.
    """
    if max_lines < 1:
        raise ValueError("max_lines must be at least 1")
    if max_chars < 1:
        raise ValueError("max_chars must be at least 1")
    if overlap < 0:
        raise ValueError("overlap must not be negative")
    overlap = min(overlap, max_lines - 1)
    lines = source.lines
    blank = [not line.strip() for line in lines]
    if all(blank):
        return []
    finder = _finder_for(_canonical_language(source.language), lines)
    segments = _cover(finder, 0, len(lines) - 1, finder(0, len(lines) - 1, 0), max_lines)
    units: list[Unit] = []
    seen: dict[tuple[int, int], int] = {}
    for start, end, name, text in _cap_chars(lines, blank, _pack(segments, blank, max_lines, overlap), max_chars):
        part = seen.get((start, end), -1) + 1  # windows of one long line share their lines, not their id
        seen[(start, end)] = part
        units.append(Unit(file=source.path, language=source.language, start_line=start + 1, end_line=end + 1,
                          text=text, name=name, part=part))
    return units


def enclosing_definition(unit: Unit, line: int) -> tuple[int, int, str] | None:
    """The innermost definition in `unit` that holds 1-based `line`: (start_line, end_line, name).

    None when the line is outside the unit, in no definition (imports, globals), or the language
    has no boundary heuristics. Agents use it to keep a claim about one function from being
    judged by the lines of a neighbouring one.
    """
    if not unit.start_line <= line <= unit.end_line:
        return None
    lines = split_lines(unit.text)
    index = line - unit.start_line
    if index >= len(lines):
        return None
    language = _canonical_language(unit.language)
    finder = _finder_for(language, lines)
    levels = [0]
    if language in ("python", "ruby"):
        levels = sorted({_indent(text) for text in lines[: index + 1] if text.strip()})
    found: _Block | None = None
    for level in levels:
        blocks = finder(0, len(lines) - 1, level)
        for _ in range(_MAX_NESTING + 1):
            block = next((b for b in blocks if b.start <= index <= b.end), None)
            if block is None:
                break
            found = block
            inner = block.inner
            if not inner or not block.start < inner[0] <= inner[1] <= block.end:
                break
            blocks = finder(*inner)
        if found:
            break
    if found is None or not found.name:
        return None
    return unit.start_line + found.start, unit.start_line + found.end, found.name


# ---------------------------------------------------------------------------------------------
# Language-independent assembly


def _canonical_language(language: str) -> str:
    key = language.strip().lower()
    return _ALIASES.get(key, key)


def _finder_for(language: str, lines: list[str]) -> _Finder:
    if language == "python":
        return _python_finder(lines)
    if language == "ruby":
        return _ruby_finder(lines)
    if language in _BRACE_LANGUAGES:
        return _brace_finder(lines, language)
    return _no_blocks


def _no_blocks(lo: int, hi: int, level: int) -> list[_Block]:
    """The finder for languages without heuristics: no boundaries, so fixed windows."""
    return []


def _cover(
    finder: _Finder, lo: int, hi: int, blocks: list[_Block], max_lines: int, nesting: int = 0
) -> list[tuple[int, int, str]]:
    """Contiguous (start, end, name) segments covering lo..hi: the blocks and the gaps between.

    Oversized containers are replaced by their head, their members and their tail, down to
    _MAX_NESTING levels (hostile files can nest thousands deep).
    """
    segments: list[tuple[int, int, str]] = []
    pos = lo
    for block in blocks:
        if block.start < pos or block.end > hi or block.start > block.end:
            continue  # defensive: a finder must never make coverage overlap or leave the range
        if block.start > pos:
            segments.append((pos, block.start - 1, ""))
        children: list[_Block] = []
        inner = block.inner
        if (
            inner and nesting < _MAX_NESTING and block.end - block.start + 1 > max_lines
            and block.start < inner[0] <= inner[1] <= block.end
        ):
            children = finder(*inner)
        if inner and children:
            first, last, _ = inner
            segments.append((block.start, first - 1, block.name))
            segments.extend(_cover(finder, first, last, children, max_lines, nesting + 1))
            if last < block.end:
                segments.append((last + 1, block.end, ""))
        else:
            segments.append((block.start, block.end, block.name))
        pos = block.end + 1
    if pos <= hi:
        segments.append((pos, hi, ""))
    return segments


def _trim(blank: list[bool], start: int, end: int) -> tuple[int, int] | None:
    """start..end without leading and trailing blank lines, or None if nothing is left."""
    while start <= end and blank[start]:
        start += 1
    while end >= start and blank[end]:
        end -= 1
    return (start, end) if start <= end else None


def _pack(
    segments: list[tuple[int, int, str]], blank: list[bool], max_lines: int, overlap: int
) -> list[tuple[int, int, str]]:
    """Greedily join consecutive segments into spans of at most max_lines; window the big ones."""
    spans: list[tuple[int, int, str]] = []
    current: tuple[int, int, str] | None = None
    for seg_start, seg_end, name in segments:
        trimmed = _trim(blank, seg_start, seg_end)
        if trimmed is None:
            continue
        start, end = trimmed
        if end - start + 1 > max_lines:
            if current:
                spans.append(current)
                current = None
            spans.extend(_windows(blank, start, end, name, max_lines, overlap))
        elif current and end - current[0] + 1 <= max_lines:
            current = (current[0], end, current[2] or name)
        else:
            if current:
                spans.append(current)
            current = (start, end, name)
    if current:
        spans.append(current)
    return spans


def _windows(
    blank: list[bool], start: int, end: int, name: str, max_lines: int, overlap: int
) -> list[tuple[int, int, str]]:
    """Windows of max_lines over start..end, each overlapping the last; the final one ends at `end`."""
    spans: list[tuple[int, int, str]] = []
    low = start
    while True:
        high = low + max_lines - 1
        if high >= end:
            low, high = max(start, end - max_lines + 1), end
        trimmed = _trim(blank, low, high)
        if trimmed and (not spans or trimmed[1] > spans[-1][1]):
            spans.append((trimmed[0], trimmed[1], name))
        if high == end:
            return spans
        low += max_lines - overlap


def _cap_chars(
    lines: list[str], blank: list[bool], spans: list[tuple[int, int, str]], max_chars: int
) -> list[tuple[int, int, str, str]]:
    """The spans with their text, (start, end, name, text), cut so no text is over max_chars."""
    out: list[tuple[int, int, str, str]] = []

    def add(start: int, end: int, name: str) -> None:
        trimmed = _trim(blank, start, end)
        if trimmed:
            out.append((trimmed[0], trimmed[1], name, "\n".join(lines[trimmed[0] : trimmed[1] + 1])))

    step = max_chars - max_chars // 8
    for start, end, name in spans:
        low, size = start, -1  # the lines low..i-1 waiting to become a unit, and their text's length
        for i in range(start, end + 1):
            length = len(lines[i])
            if low < i and size + 1 + length > max_chars:
                add(low, i - 1, name)
                low, size = i, -1
            if length <= max_chars:
                size += 1 + length
                continue
            # One line too long for a unit: windows over it, the last one ending at its end.
            line = lines[i]
            for at in range(0, length, step):
                window = line[at : at + max_chars] if at + max_chars < length else line[-max_chars:]
                if window.strip():
                    out.append((i, i, name, window))
                if at + max_chars >= length:
                    break
            low, size = i + 1, -1
        if low <= end:
            add(low, end, name)
    return out


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


# ---------------------------------------------------------------------------------------------
# Python

_PY_DEF = re.compile(r"(async\s+def|def|class)\s+([A-Za-z_]\w*)")


def _python_statement_starts(lines: list[str]) -> list[bool]:
    """For each line, whether it begins a logical line (not inside a string, bracket or continuation)."""
    starts: list[bool] = []
    quote: str | None = None
    depth = 0
    continued = False
    for line in lines:
        starts.append(quote is None and depth == 0 and not continued)
        i, n, comment = 0, len(line), False
        while i < n:
            ch = line[i]
            if quote is not None:
                if ch == "\\":
                    i += 2
                elif line.startswith(quote, i):
                    i += len(quote)
                    quote = None
                else:
                    i += 1
                continue
            if ch == "#":
                comment = True
                break
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            elif ch in "\"'":
                quote = ch * 3 if line.startswith(ch * 3, i) else ch
                i += len(quote)
                continue
            i += 1
        if quote is not None and len(quote) == 1 and not line.endswith("\\"):
            quote = None  # an unterminated one-line string ends with its line
        continued = not comment and quote is None and line.endswith("\\")
    return starts


def _python_finder(lines: list[str]) -> _Finder:
    starts = _python_statement_starts(lines)

    def is_comment(i: int, indent: int) -> bool:
        return starts[i] and lines[i].lstrip().startswith("#") and _indent(lines[i]) <= indent

    def find(lo: int, hi: int, indent: int) -> list[_Block]:
        anchors = [
            i for i in range(lo, hi + 1)
            if starts[i] and lines[i].strip() and not lines[i].lstrip().startswith("#")
            and _indent(lines[i]) <= indent
        ]
        # (group start, anchor line, def match or None); decorators join the definition below them
        items: list[tuple[int, int, re.Match[str] | None]] = []
        pending: int | None = None
        for a in anchors:
            text = lines[a].lstrip()
            if text.startswith("@"):
                pending = a if pending is None else pending
                continue
            match = _PY_DEF.match(text)
            if pending is not None and not match:
                items.append((pending, pending, None))
            items.append((pending if pending is not None and match else a, a, match))
            pending = None
        if pending is not None:
            items.append((pending, pending, None))
        groups: list[tuple[int, int, re.Match[str] | None]] = []
        for start, anchor, match in items:
            while start > lo and is_comment(start - 1, indent):
                start -= 1
            groups.append((start, anchor, match))
        blocks: list[_Block] = []
        for k, (start, anchor, match) in enumerate(groups):
            if match is None:
                continue
            end = groups[k + 1][0] - 1 if k + 1 < len(groups) else hi
            while end > anchor and not lines[end].strip():
                end -= 1
            inner = None
            if match.group(1) == "class":
                body = next(
                    (i for i in range(anchor + 1, end + 1)
                     if starts[i] and lines[i].strip() and not lines[i].lstrip().startswith("#")
                     and _indent(lines[i]) > indent),
                    None,
                )
                if body is not None:
                    inner = (anchor + 1, end, _indent(lines[body]))
            blocks.append(_Block(start, end, match.group(2), inner))
        return blocks

    return find


# ---------------------------------------------------------------------------------------------
# Ruby

_RUBY_START = re.compile(r"(def|class|module)\b\s*(?:self\.)?([^\s(;<]*)")
_RUBY_DO = re.compile(r"\bdo(?:\s*\|[^|]*\|)?$")  # applied to the end of a right-stripped line
# Header patterns only ever need the start (or, for a Ruby `do`, the end) of a line. Matching is
# limited to this many characters, so one enormous line cannot make any pattern slow.
_MATCH_CHARS = 400
_RUBY_ONE_LINE = re.compile(r"[;\s]end\s*$")
_RUBY_ENDLESS = re.compile(r"def\s+[\w.?!]+(?:\([^)]*\)\s*=|\s+=)(?![=~])")
_RUBY_END = re.compile(r"end\b")
_RUBY_HEREDOC = re.compile(r"<<[~-]?(?:(['\"`])([A-Za-z_]\w*)\1|([A-Z_][A-Z0-9_]*))")


def _strip_ruby_comment(line: str) -> str:
    """The line without a trailing `#` comment, ignoring `#` inside quotes."""
    quote: str | None = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote is not None:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:i]
        i += 1
    return line


def _ruby_code(lines: list[str]) -> list[str | None]:
    """Each line's code without comments, or None for lines inside heredocs and =begin blocks."""
    out: list[str | None] = []
    terminators: list[str] = []
    in_doc = False
    for line in lines:
        if in_doc:
            out.append(None)
            in_doc = not line.startswith("=end")
        elif terminators:
            out.append(None)
            if line.strip() == terminators[0]:
                terminators.pop(0)
        elif line.startswith("=begin"):
            out.append(None)
            in_doc = True
        else:
            code = _strip_ruby_comment(line)
            out.append(code)
            terminators.extend(m.group(2) or m.group(3) for m in _RUBY_HEREDOC.finditer(code))
    return out


def _ruby_finder(lines: list[str]) -> _Finder:
    codes = _ruby_code(lines)
    ends: dict[int, list[int]] = {}
    for i, code in enumerate(codes):
        if code is not None and _RUBY_END.match(code.strip()):
            ends.setdefault(_indent(lines[i]), []).append(i)

    def is_comment(i: int, indent: int) -> bool:
        code = codes[i]
        return code is not None and not code.strip() and bool(lines[i].strip()) and _indent(lines[i]) == indent

    def find(lo: int, hi: int, indent: int) -> list[_Block]:
        blocks: list[_Block] = []
        floor, i = lo, lo
        while i <= hi:
            code = codes[i]
            text = code.strip() if code is not None else ""
            head, tail = text[:_MATCH_CHARS], text[-_MATCH_CHARS:]
            match = _RUBY_START.match(head) if text and _indent(lines[i]) == indent else None
            if not text or _indent(lines[i]) != indent or not (match or _RUBY_DO.search(tail)):
                i += 1
                continue
            if match and (_RUBY_ONE_LINE.search(tail) or _RUBY_ENDLESS.match(head)):
                end = i
            else:
                candidates = ends.get(indent, [])
                k = bisect_left(candidates, i + 1)
                if k == len(candidates) or candidates[k] > hi:
                    i += 1
                    continue
                end = candidates[k]
            start = i
            while start > floor and is_comment(start - 1, indent):
                start -= 1
            inner = None
            if match and match.group(1) in ("class", "module") and end > i:
                body = next(
                    (j for j in range(i + 1, end)
                     if codes[j] is not None and (codes[j] or "").strip() and _indent(lines[j]) > indent),
                    None,
                )
                if body is not None:
                    inner = (i + 1, end, _indent(lines[body]))
            blocks.append(_Block(start, end, match.group(2) if match else "", inner))
            floor = i = end + 1
        return blocks

    return find


# ---------------------------------------------------------------------------------------------
# Brace languages


@dataclass(frozen=True, slots=True)
class _Line:
    """What the brace lexer learned about one line."""

    depth: int  # brace depth at the start of the line
    end_depth: int  # brace depth at the end of the line
    peak: int  # deepest brace depth reached on the line
    code: str  # the line without comments, string contents elided to "", stripped
    directive: bool  # a C preprocessor line (its braces are not counted)


_CHAR_LITERAL = re.compile(r"'(?:\\(?:u\{[0-9A-Fa-f]{1,6}\}|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|.)|[^\\'])'")
_RUST_RAW = re.compile(r'b?r(#*)"')
_JS_FUNCTION_HEAD = re.compile(r"(?<![\w$.])function(?![\w$])[\s*]*(?:[\w$]+\s*)?")
_PHP_HEREDOC = re.compile(r"""<<<[ \t]*(['"]?)([A-Za-z_]\w*)\1""")
_PHP_OPEN = re.compile(r"<\?(?:php\b|=)", re.IGNORECASE)
_CPP_RAW = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s]{0,16})\(')
_REGEX_KEYWORD = re.compile(r"(?:^|[^\w$])(?:return|typeof|case|in|of|delete|void|throw|new|yield|await)$")
_TRIPLE_QUOTE_ESCAPES = {"java": True, "swift": True, "kotlin": False, "scala": False, "csharp": False}


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_$"


def _regex_ends(line: str) -> list[int | None]:
    """ends[i + 1] is where a JavaScript regex literal starting at line[i] == '/' ends, or None.

    One right-to-left pass gives the answer for every '/' on the line. Scanning forward from each
    '/' instead costs time quadratic in the line's length on a line like '/[/[/[...'.
    """
    n = len(line)
    outside: list[int | None] = [None] * (n + 2)  # scanning from j, not in a [...] class
    inside: list[int | None] = [None] * (n + 2)  # scanning from j, in a class
    for j in range(n - 1, -1, -1):
        ch = line[j]
        if ch == "\\":
            outside[j], inside[j] = outside[j + 2], inside[j + 2]
            continue
        outside[j] = j + 1 if ch == "/" else inside[j + 1] if ch == "[" else outside[j + 1]
        inside[j] = outside[j + 1] if ch == "]" else inside[j + 1]
    return outside


def _opens_function_params(line: str, i: int) -> bool:
    """Whether the `(` at line[i] opens the parameter list of a JavaScript `function`."""
    at = line.rfind("function", max(0, i - 120), i)
    return at >= 0 and _JS_FUNCTION_HEAD.fullmatch(line, at, i) is not None


def _lex_braces(lines: list[str], language: str) -> list[_Line]:
    """Track brace depth line by line, skipping braces inside strings, comments and directives."""
    js = language in ("javascript", "typescript")
    nested_comments = language in ("rust", "swift", "kotlin", "scala")
    directives = language in ("c", "cpp", "csharp")
    quote_strings = js or language == "php"  # ' delimits strings rather than char literals
    multiline_plain = language in ("rust", "php")
    triple = _TRIPLE_QUOTE_ESCAPES.get(language)
    out: list[_Line] = []
    depth = 0
    comment = 0
    string: tuple[str, bool, bool] | None = None  # (terminator, backslash escapes, may span lines)
    templates: list[int] = []  # brace depth inside each open JavaScript `${ ... }`
    directive_continues = False
    heredoc: str | None = None  # the label that ends the PHP heredoc or nowdoc we are inside
    html = False  # PHP: after `?>`, until the next `<?php`
    parens = 0  # JavaScript: open `(`
    params_at = 0  # JavaScript: `parens` just inside a `function (...)` parameter list, else 0
    for line in lines:
        i = 0
        if heredoc is not None:
            rest = line.lstrip()
            if not rest.startswith(heredoc) or _is_ident_char((rest[len(heredoc):] + " ")[0]):
                out.append(_Line(depth, depth, depth, "", False))
                continue
            i = len(line) - len(rest) + len(heredoc)
            heredoc = None
        if directives and not comment and string is None and (directive_continues or line.lstrip().startswith("#")):
            directive_continues = line.endswith("\\")
            out.append(_Line(depth, depth, depth, line.strip(), True))
            continue
        start = peak = depth
        code: list[str] = []
        regex_ends: list[int | None] | None = None  # worked out at the line's first possible regex
        n = len(line)
        while i < n:
            ch = line[i]
            if html:
                reopen = _PHP_OPEN.search(line, i)
                if reopen is None:
                    break
                html = False
                i = reopen.end()
                continue
            if comment:
                if line.startswith("*/", i):
                    comment -= 1
                    i += 2
                elif nested_comments and line.startswith("/*", i):
                    comment += 1
                    i += 2
                else:
                    i += 1
                continue
            if string is not None:
                term, escapes, _ = string
                if escapes and ch == "\\":
                    i += 2
                elif line.startswith(term, i):
                    string = None
                    i += len(term)
                elif js and term == "`" and line.startswith("${", i):
                    templates.append(0)
                    string = None
                    i += 2
                else:
                    i += 1
                continue
            before = line[i - 1] if i else ""
            if ch == "/" and line.startswith("//", i):
                break
            if ch == "/" and line.startswith("/*", i):
                comment = 1
                i += 2
                continue
            if ch == "#" and language == "php" and not line.startswith("#[", i):
                break
            if params_at and not templates and ch in "{}":
                pass  # a pattern, type or default value in the parameters, not a block
            elif ch == "{":
                if templates:
                    templates[-1] += 1
                else:
                    depth += 1
                    peak = max(peak, depth)
            elif ch == "}":
                if templates and not templates[-1]:
                    templates.pop()
                    string = ("`", True, True)
                    i += 1
                    continue
                if templates:
                    templates[-1] -= 1
                else:
                    depth = max(0, depth - 1)
            elif triple is not None and line.startswith('"""', i):
                string = ('"""', triple, True)
            elif ch == '"':
                verbatim = language == "csharp" and before == "@"
                string = ('"', not verbatim, multiline_plain or verbatim)
            elif ch == "'" and quote_strings:
                string = ("'", True, multiline_plain)
            elif ch == "'" and (literal := _CHAR_LITERAL.match(line, i)):
                code.append("''")
                i = literal.end()
                continue
            elif ch == "`":
                string = ("`", js, js or language == "go")
            elif ch in "rb" and language == "rust" and not _is_ident_char(before) and (raw := _RUST_RAW.match(line, i)):
                string = ('"' + raw.group(1), False, True)
                i = raw.end() - 1
            elif ch in "uULR" and language == "cpp" and not _is_ident_char(before) and (raw := _CPP_RAW.match(line, i)):
                string = (")" + raw.group(1) + '"', False, True)
                i = raw.end() - 1
            elif ch == "<" and language == "php" and (doc := _PHP_HEREDOC.match(line, i)):
                heredoc = doc.group(2)
                code.append('""')
                i = doc.end()
                continue
            elif ch == "?" and language == "php" and line.startswith("?>", i):
                html = True
                i += 2
                continue
            elif ch == "(" and js:
                parens += 1
                if not params_at and _opens_function_params(line, i):
                    params_at = parens
            elif ch == ")" and js:
                if params_at == parens:
                    params_at = 0
                parens = max(0, parens - 1)
            elif ch == "/" and js:
                tail = "".join(code[-16:]).rstrip()
                if not tail or tail[-1] in "(,=:[!&|?{};+-*%<>~^" or _REGEX_KEYWORD.search(tail):
                    if regex_ends is None:
                        regex_ends = _regex_ends(line)
                    stop = regex_ends[i + 1]
                    if stop is not None:
                        code.append("/r/")
                        i = stop
                        continue
            if string is not None:
                code.append('""')
                i += len(string[0]) if string[0] == '"""' else 1
                continue
            code.append(ch)
            i += 1
        if string is not None and not string[2]:
            string = None
        out.append(_Line(start, depth, peak, "".join(code).strip(), False))
    return out


_DEF_START = re.compile(
    r"(?:export|default|pub|public|private|protected|internal|static|final|abstract|async|unsafe|"
    r"extern|inline|virtual|override|open|data|sealed|func|fn|fun|function|def|class|struct|"
    r"interface|enum|trait|impl|mod|namespace|object|type|template|module|record|union|typedef|"
    r"const|let|var|val|package|import|use)\b"
)
_CONTINUATION_KEYWORD = re.compile(r"(?:where|throws|extends|implements|with|requires)\b")
_TYPE_WORDS = re.compile(r"[\w\s*&:<>,\[\]]+")
_CALL_START = re.compile(r"[A-Za-z_~][\w:~]*\s*\(")
_CONTAINER = re.compile(
    r"(?<![\w$.])(?:class|struct|interface|enum|trait|impl|mod|namespace|object|extension|protocol|"
    r"record|union|module)(?![\w$.])"
)
_NAMED_CONTAINER = re.compile(
    r"(?<![\w$.])(?:(?:class|struct|interface|enum|trait|mod|namespace|object|extension|protocol|"
    r"record|union|module)\s+)+([A-Za-z_$][\w$]*)"
)
_IMPL_FOR = re.compile(r"\bimpl\b.*?\bfor\s+([A-Za-z_][\w:]*)")
_IMPL = re.compile(r"\bimpl(?:\s*<.*?>)?\s+([A-Za-z_][\w:]*)")
_GO_TYPE = re.compile(r"type\s+([A-Za-z_]\w*)")
_FUNC = re.compile(r"(?<![\w$.])(?:function|func|fun|fn|def)\b\s*\*?\s*(?:\([^)]*\)\s*)?([A-Za-z_$][\w$]*)")
_BINDING = re.compile(r"(?<![\w$.])(?:const|let|var|val)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=(?!=)")
_CALL_NAME = re.compile(r"[^(=]*?(?<![\w$.~:])([A-Za-z_~$][\w$~]*(?:::[A-Za-z_~][\w~]*)*)\s*\(")
_NOT_NAMES = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "sizeof", "foreach", "elseif", "synchronized",
     "using", "lock", "with", "match", "when", "guard", "defer", "go", "else", "do", "try", "typeof",
     "new", "function", "super", "this", "extends", "implements", "where", "fixed", "checked"}
)


def _brace_name(header: str, language: str) -> tuple[str, bool]:
    """(identifier, is_container) for a block whose header code is `header`."""
    header = header[:_MATCH_CHARS]
    container = _CONTAINER.search(header) is not None or header.startswith('extern ""')
    if language in ("c", "cpp") and "(" in header:
        container = False  # `struct node *make(int v) {` is a function returning a struct
    if language == "rust":
        impl = _IMPL_FOR.search(header) or _IMPL.search(header)
        if impl:
            return impl.group(1).rsplit("::", 1)[-1], True
    if language == "go" and (go_type := _GO_TYPE.match(header)):
        return go_type.group(1), container
    if container and (named := _NAMED_CONTAINER.search(header)) and named.group(1) not in _NOT_NAMES:
        return named.group(1), True
    for pattern in (_FUNC, _BINDING, _CALL_NAME):
        found = pattern.match(header) if pattern is _CALL_NAME else pattern.search(header)
        if found and (pattern is _FUNC or found.group(1) not in _NOT_NAMES):
            return found.group(1), container
    return "", container


def _is_attribute(code: str, language: str) -> bool:
    if code.startswith("#!["):
        return False  # a Rust inner attribute belongs to the whole file
    return code.startswith(("@", "#[")) or (language == "csharp" and code.startswith("[") and code.endswith("]"))


def _brace_finder(lines: list[str], language: str) -> _Finder:
    info = _lex_braces(lines, language)

    def header_start(open_line: int, floor: int, level: int) -> int:
        """The first line of the declaration whose block opens on open_line."""
        head = open_line
        while head > floor and open_line - head < 10:
            current = info[head].code
            prev = info[head - 1]
            text = prev.code
            if prev.directive or not text or prev.depth != level or prev.end_depth != level or text[-1] in ";}":
                break
            if text[-1] in ",({" or current[:1] in "{)":
                head -= 1  # a parameter list or a lone brace: the declaration plainly goes on
                continue
            if _DEF_START.match(current):
                break
            joined = (
                text[-1] in "=|&+-*/:<>?.["
                or (bool(current) and current[0] in "].,:?&|+-*/=>")
                or _CONTINUATION_KEYWORD.match(current) is not None
                or _indent(lines[head]) > _indent(lines[head - 1])
                or (_TYPE_WORDS.fullmatch(text) is not None and _CALL_START.match(current) is not None)
            )
            if not joined:
                break
            head -= 1
        return head

    def attach_above(head: int, floor: int, level: int) -> int:
        """Extend a definition upwards over the comments and attributes directly above it."""
        start = head
        while start > floor:
            prev = info[start - 1]
            if not lines[start - 1].strip() or prev.directive or prev.depth != level or prev.end_depth != level:
                break
            if prev.code and not _is_attribute(prev.code, language):
                break
            start -= 1
        return start

    def find(lo: int, hi: int, level: int) -> list[_Block]:
        blocks: list[_Block] = []
        floor, i = lo, lo
        while i <= hi:
            line = info[i]
            if line.directive or line.depth != level or line.peak <= level:
                i += 1
                continue
            end = i
            while end < hi and info[end].end_depth > level:
                end += 1
            head = header_start(i, floor, level)
            header = " ".join([info[k].code for k in range(head, i)] + [line.code.split("{", 1)[0]]).strip()
            name, container = _brace_name(header, language)
            inner = (i + 1, end, level + 1) if container and end > i else None
            blocks.append(_Block(attach_above(head, floor, level), end, name, inner))
            floor = i = end + 1
        return blocks

    return find
