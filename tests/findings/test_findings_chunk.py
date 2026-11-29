"""Failing tests for proven defects in how code is cut into units and how definitions are found.

Each test is one finding. It collects every failing case and asserts once, so the number of
failing tests is the number of findings still open.
"""
from __future__ import annotations

from araxy.chunker import chunk_file, enclosing_definition
from araxy.symbols import SymbolIndex
from araxy.types import SourceFile


def _lookup(language: str, text: str, name: str, **kw):
    return SymbolIndex([SourceFile("f." + language, language, text)]).lookup(name, **kw)


def _lookup_span(language: str, text: str, name: str):
    found = _lookup(language, text, name, limit=1)
    return (found[0].start_line, found[0].end_line) if found else None


def test_C1_c_definitions_with_own_line_return_type_or_wrapped_params_are_found():
    """symbols.py SymbolIndex: 'Index, per language, definitions of functions' (README: Araxy looks up the definition)."""
    source = (
        "static int\n"                                   # 1
        "parse_request(char *buf)\n"                     # 2
        "{\n"
        "    return 111;\n"                              # 4
        "}\n"
        "\n"
        "static int probe(struct device *dev,\n"         # 7
        "                 const char *name)\n"
        "{\n"
        "    return 222;\n"                              # 10
        "}\n"
        "\n"
        "int\n"                                          # 13
        "main (int argc, char **argv)\n"                 # 14
        "{\n"
        "    return 333;\n"                              # 16
        "}\n"
    )
    cases = {"parse_request": ((1, 2), "return 111;"), "probe": ((7,), "return 222;"), "main": ((13, 14), "return 333;")}
    failures = []
    for name, (starts, body) in cases.items():
        found = _lookup("c", source, name, limit=1)
        if not found or found[0].start_line not in starts or body not in found[0].text:
            failures.append((name, [(s.start_line, s.end_line) for s in found]))
    assert not failures, f"definitions not returned with their body: {failures}"


def test_C2_balanced_braces_in_signature_do_not_end_the_snippet():
    """symbols.py lookup: 'runs to the end of the definition (balanced braces, or the indented block for Python)'."""
    cases = [
        ("javascript", "init", "function init(options = {}) {\n  const db = connect(options.url);\n  return db.query(options.sql);\n}\n", (1, 4)),
        ("javascript", "Button", "function Button({ label, onClick }) {\n  return h('button', { onClick }, label);\n}\n", (1, 3)),
        ("typescript", "handler", "export function handler(req: { body: string }): void {\n  const sql = 'select ' + req.body;\n  db.run(sql);\n}\n", (1, 4)),
        ("go", "process", 'func process(data map[string]interface{}) error {\n\tx := data["a"]\n\treturn exec(x)\n}\n', (1, 4)),
        ("go", "worker", "func worker(done chan struct{}) {\n\t<-done\n\trun()\n}\n", (1, 4)),
    ]
    failures = []
    for language, name, source, expected in cases:
        got = _lookup_span(language, source, name)
        if got != expected:
            failures.append((language, name, got, expected))
    assert not failures, f"snippet ended early: {failures}"


def test_C3_lookup_returns_the_definition_not_an_earlier_call_site():
    """symbols.py SymbolIndex: 'Calls and uses are not definitions.'"""
    cases = [
        ("kotlin", "compute", "fun run(): Int {\n    return compute(2)\n}\n\nfun compute(x: Int): Int {\n    return x * 2\n}\n", 5),
        ("swift", "compute", "func run() -> Int {\n    return compute(2)\n}\n\nfunc compute(_ x: Int) -> Int {\n    return x * 2\n}\n", 5),
        ("scala", "compute", "object A {\n  def run(): Int = {\n    return compute(2)\n  }\n  def compute(x: Int): Int = x * 2\n}\n", 5),
        ("javascript", "connect", "function main() {\n  connect(opts, function(err) {\n    run();\n  });\n}\n\nfunction connect(o, cb) {\n  cb(null);\n}\n", 7),
    ]
    failures = []
    for language, name, source, definition_line in cases:
        found = _lookup(language, source, name, limit=1)
        got = found[0].start_line if found else None
        if got != definition_line:
            failures.append((language, name, got, definition_line))
    assert not failures, f"lookup(limit=1) returned something other than the definition: {failures}"


def _php_function(i: int) -> str:
    return f"function f{i}($x) {{\n    $y = $x + {i};\n    $z = $y * 2;\n    $w = $z - 1;\n    $v = $w . 'a';\n    return $v;\n}}\n"


def test_C4_php_apostrophe_in_heredoc_or_inline_html_does_not_swallow_later_functions():
    """chunker.chunk_file: a brace definition 'ends where its braces balance (ignore braces inside strings and comments)'."""
    heads = {
        "heredoc": "<?php\nfunction render($user) {\n    echo <<<EOT\nDon't forget this page\nEOT;\n    return 1;\n}\n",
        "inline html": "<?php\nfunction a() {\n    return 1;\n}\n?>\n<p>You can't see this</p>\n<?php\n",
    }
    failures = []
    for label, head in heads.items():
        source = head + "\n".join(_php_function(i) for i in range(30))
        sf = SourceFile("v.php", "php", source)
        lines = sf.lines
        spans, start = [], None
        for n, line in enumerate(lines, 1):
            if line.startswith("function "):
                start = n
            if line == "}" and start:
                spans.append((start, n))
                start = None
        assert len(spans) == 31
        bad = [
            (u.start_line, u.end_line)
            for u in chunk_file(sf)
            if any(a < u.start_line <= b or a <= u.end_line < b for a, b in spans)
        ]
        if bad:
            failures.append((label, bad))
    assert not failures, f"units start or end inside a function body: {failures}"


def test_C5_braces_in_a_ts_js_parameter_list_do_not_split_the_function():
    """chunker.chunk_file: a definition 'ends where its braces balance'; README: each file is cut into units, usually one function."""
    def body(count: int) -> str:
        return "".join(f"  const v{i} = compute(v{i - 1 if i else 0}, {i});\n" for i in range(count))

    signatures = {
        "javascript": ("pMap", "export default async function pMap(\n  iterable,\n  mapper,\n  {\n    concurrency = 1,\n    signal,\n  } = {},\n) {\n"),
        "typescript": ("connect", "export function connect(\n  { host, port }: { host: string; port: number },\n  timeoutMs: number,\n): Promise<void> {\n"),
    }
    failures = []
    for language, (name, signature) in signatures.items():
        for count in (20, 200):  # one unit, then windows of a function longer than max_lines
            source = signature + body(count) + "  return v0;\n}\n"
            sf = SourceFile("m." + ("js" if language == "javascript" else "ts"), language, source)
            total = len(sf.lines)
            units = chunk_file(sf)
            inside = signature.count("\n") + 3  # a statement of the body
            unit = next(u for u in units if u.start_line <= inside <= u.end_line)
            got = enclosing_definition(unit, inside)
            wrong_names = sorted({u.name for u in units if u.name != name})
            if wrong_names or got is None or got[2] != name or got[0] != 1 or (count == 20 and got[1] != total):
                failures.append((language, count, wrong_names, got))
    assert not failures, f"function split into a named stub and a nameless body: {failures}"


def test_C6_functions_named_like_keywords_get_their_real_names():
    """chunker.chunk_file: 'name is the first definition's identifier'; enclosing_definition returns '(start_line, end_line, name)'."""
    cases = [
        ("rust", "new", "impl Parser {\n    pub fn new(input: &str) -> Self {\n        Parser { input: input.into() }\n    }\n}\n", 3),
        ("rust", "go", "pub(crate) async fn go() {\n    run().await;\n}\n", 2),
        ("go", "lock", "package rt\n\nfunc (t *timer) lock() {\n\tlockWithRank(&t.mu)\n}\n", 4),
        ("go", "match", "package rx\n\nfunc (m *machine) match(i input, pos int) bool {\n\treturn m.step(i, pos)\n}\n", 4),
        ("php", "with", "<?php\nclass Q {\n    public function with(array $rel): static {\n        return $this;\n    }\n}\n", 4),
    ]
    failures = []
    for language, name, source, body_line in cases:
        sf = SourceFile("x." + language, language, source)
        units = chunk_file(sf)
        unit = next(u for u in units if u.start_line <= body_line <= u.end_line)
        got = enclosing_definition(unit, body_line)
        found = _lookup(language, source, name)
        if got is None or got[2] != name or not found:
            failures.append((language, name, got, [(s.start_line, s.end_line) for s in found]))
    assert not failures, f"wrong or missing name: {failures}"


def test_C7_python_brackets_inside_strings_and_comments_do_not_extend_the_definition():
    """symbols.py lookup: a snippet 'runs to the end of the definition (... the indented block for Python)'."""
    cases = [
        ("parse", 'def parse(s):\n    parts = s.split("(")\n    return parts[0]\n\ndef other():\n    return 1\n', (1, 3)),
        ("f", 'def f(s):\n    return re.match(r"\\(", s)\n\ndef g():\n    return 1\n', (1, 2)),
        ("h", "def h(s):\n    # see (note below\n    return s\n\ndef i():\n    return 1\n", (1, 3)),
        ("j", 'def j(s):\n    """Returns the value (or None."""\n    return s\n\ndef k():\n    return 1\n', (1, 3)),
    ]
    failures = []
    for name, source, expected in cases:
        got = _lookup_span("python", source, name)
        if got != expected:
            failures.append((name, got, expected))
    assert not failures, f"definition end wrong: {failures}"


def test_C8_ruby_one_line_definitions_do_not_swallow_the_next_definition():
    """symbols.py lookup: a snippet 'runs to the end of the definition'; a one-line definition ends on its own line."""
    cases = [
        ("one", "class A\n  def one; 1; end\n\n  def two\n    2\n  end\nend\n", (2, 2)),
        ("one", "class A\n  def one = 1\n\n  def two\n    2\n  end\nend\n", (2, 2)),
        ("E", "class E < StandardError; end\n\nclass F\n  def x\n  end\nend\n", (1, 1)),
    ]
    failures = []
    for name, source, expected in cases:
        got = _lookup_span("ruby", source, name)
        if got != expected:
            failures.append((name, got, expected))
    assert not failures, f"definition end wrong: {failures}"


def _big_python_class() -> str:
    out = ["class Views:"]
    for m in range(12):
        out += [f"    def m{m}(self, x):"] + [f"        y{k} = x + {k}" for k in range(18)] + ["        return y0", ""]
    return "\n".join(out) + "\n"


def _big_ruby_class() -> str:
    out = ["class Views"]
    for m in range(12):
        out += [f"  def m{m}(x)"] + [f"    y{k} = x + {k}" for k in range(18)] + ["    y0", "  end", ""]
    return "\n".join(out + ["end"]) + "\n"


def test_C9_enclosing_definition_finds_methods_in_every_unit_of_a_big_class():
    """chunker.enclosing_definition: 'The innermost definition in `unit` that holds 1-based `line`: (start_line, end_line, name)'."""
    failures = []
    for language, source in (("python", _big_python_class()), ("ruby", _big_ruby_class())):
        sf = SourceFile("v", language, source)
        lines = sf.lines
        units = chunk_file(sf)
        assert len(units) > 1, "the class must be cut into several units for this test to mean anything"
        length = 20 if language == "python" else 21  # def line, 18 body lines, return (and `end` in Ruby)
        methods = {
            text.strip().split("(")[0][4:]: (number, number + length - 1)
            for number, text in enumerate(lines, 1)
            if text.strip().startswith("def m")
        }
        for name, (first, last) in methods.items():
            unit = next((u for u in units if u.start_line <= first and last <= u.end_line), None)
            if unit is None:
                continue
            probe = first + 2
            got = enclosing_definition(unit, probe)
            if got != (first, last, name):
                failures.append((language, name, unit.start_line, got, (first, last, name)))
    assert not failures, f"enclosing_definition missed the method: {failures}"
