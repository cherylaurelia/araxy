"""Tests for araxy.symbols: a regex index of definitions."""
from __future__ import annotations

import time

import pytest

from araxy.symbols import SymbolIndex
from araxy.types import SourceFile

PY = """import os


def helper(x):
    y = x
    return y


class Store:
    def get(self, key):
        return self.data[
            key
        ]

    async def fetch(self):
        return 1


helper(3)
x = Store().get("a")
"""

C = """#include <string.h>
#define COPY(d, s) memcpy(d, s, \\
    strlen(s))

static int copy_name(char *dst, const char *src) {
    if (src) { strcpy(dst, src); }
    return 0;
}

struct packet {
    int len;
};

typedef unsigned long size_type;

int main(void)
{
    copy_name(a, b);
    return 0;
}
"""

JS = """export function run(req, res) {
  exec(req.query.cmd);
}
const handler = async (req) => {
  return run(req);
};
class Router {
  route(path) {
    return path;
  }
}
run(1);
"""

GO = """package main

func Serve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	use(q)
}

func (s *Server) Handle(x int) error {
	return nil
}

type Server struct {
	addr string
}
"""

RUBY = """class Users
  def find(id)
    User.where("id = #{id}")
  end
end
"""


@pytest.fixture
def index() -> SymbolIndex:
    return SymbolIndex([
        SourceFile("app/a.py", "python", PY),
        SourceFile("native/b.c", "c", C),
        SourceFile("web/c.js", "javascript", JS),
        SourceFile("svc/main.go", "go", GO),
        SourceFile("models/u.rb", "ruby", RUBY),
    ])


def spans(snippets: list) -> list[tuple[str, int, int]]:
    return [(s.file, s.start_line, s.end_line) for s in snippets]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("helper", [("app/a.py", 4, 6)]),
        ("Store", [("app/a.py", 9, 16)]),
        ("self.get", [("app/a.py", 10, 13)]),
        ("Store.fetch", [("app/a.py", 15, 16)]),
        ("COPY", [("native/b.c", 2, 3)]),
        ("copy_name", [("native/b.c", 5, 8)]),
        ("packet", [("native/b.c", 10, 12)]),
        ("size_type", [("native/b.c", 14, 14)]),
        ("main", [("native/b.c", 16, 20)]),
        ("run", [("web/c.js", 1, 3)]),
        ("handler", [("web/c.js", 4, 6)]),
        ("Router::route", [("web/c.js", 8, 10)]),
        ("Serve", [("svc/main.go", 3, 6)]),
        ("s.Handle", [("svc/main.go", 8, 10)]),
        ("Server", [("svc/main.go", 12, 14)]),
        ("Users", [("models/u.rb", 1, 5)]),
        ("obj->find", [("models/u.rb", 2, 4)]),
        ("find()", [("models/u.rb", 2, 4)]),
    ],
)
def test_lookup_definitions(index: SymbolIndex, name: str, expected: list[tuple[str, int, int]]) -> None:
    assert spans(index.lookup(name)) == expected


def test_snippet_text_and_symbol(index: SymbolIndex) -> None:
    (snippet,) = index.lookup("helper")
    assert snippet.text == "def helper(x):\n    y = x\n    return y"
    assert snippet.symbol == "helper"


def test_calls_and_uses_are_not_definitions(index: SymbolIndex) -> None:
    for snippet in index.lookup("run") + index.lookup("copy_name") + index.lookup("helper"):
        assert "(" in snippet.text.splitlines()[0]
        assert not snippet.text.startswith(("run(1)", "helper(3)", "    copy_name(a, b)"))
    assert index.lookup("strcpy") == []
    assert index.lookup("exec") == []


@pytest.mark.parametrize("name", ["", "nope", "1abc", "a b", "a;b", "x.", "../etc", "a" * 1000, "foo(bar)"])
def test_unknown_or_bad_names(index: SymbolIndex, name: str) -> None:
    assert index.lookup(name) == []


def test_len_counts_definitions(index: SymbolIndex) -> None:
    # helper Store get fetch | COPY copy_name packet size_type main | run handler Router route
    # | Serve Handle Server | Users find
    assert len(index) == 18
    assert len(SymbolIndex([])) == 0


def test_prefer_file_then_directory() -> None:
    files = [
        SourceFile("z/other.py", "python", "def f():\n    return 0\n"),
        SourceFile("pkg/sib.py", "python", "def f():\n    return 1\n"),
        SourceFile("pkg/me.py", "python", "x = 1\n\ndef f():\n    return 2\n"),
    ]
    index = SymbolIndex(files)
    assert [s.file for s in index.lookup("f", prefer_file="pkg/me.py")] == ["pkg/me.py", "pkg/sib.py", "z/other.py"]
    assert [s.file for s in index.lookup("f", prefer_file="z/new.py")][0] == "z/other.py"
    assert [s.file for s in index.lookup("f", limit=1)] == ["pkg/me.py"]
    assert index.lookup("f", limit=0) == []


def test_context_lines_caps_the_snippet() -> None:
    body = "\n".join(f"    x{i} = {i}" for i in range(200))
    index = SymbolIndex([SourceFile("a.py", "python", f"def big():\n{body}\n")])
    (snippet,) = index.lookup("big", context_lines=10)
    assert (snippet.start_line, snippet.end_line) == (1, 10)
    assert len(snippet.text.splitlines()) == 10


def test_braces_in_strings_and_comments_do_not_end_early() -> None:
    js = 'function f(a) {\n  const s = "}";\n  // }\n  /* } */\n  return a;\n}\nfunction g() {}\n'
    (snippet,) = SymbolIndex([SourceFile("a.js", "javascript", js)]).lookup("f")
    assert (snippet.start_line, snippet.end_line) == (1, 6)


def test_unknown_language_indexes_nothing() -> None:
    assert len(SymbolIndex([SourceFile("a.txt", "text", "def f():\n  pass\n")])) == 0


def test_c_calls_and_macro_bodies_are_not_definitions() -> None:
    code = "#define LOG(x) \\\n    log_line(x)\nvoid f(void) {\n    g(a,\n      h(b));\n    if (k(c)) {}\n}\nFoo::Foo(int a) : b(a) {}\n"
    index = SymbolIndex([SourceFile("a.cpp", "cpp", code)])
    assert len(index) == 3
    assert [s.start_line for s in index.lookup("LOG") + index.lookup("f") + index.lookup("Foo")] == [1, 3, 8]
    assert all(index.lookup(name) == [] for name in ("log_line", "g", "h", "k"))


def test_hostile_long_lines_are_fast() -> None:
    hostile = "\n".join(["a " * 999, "a::" * 600, "f(" * 900, "static " + "x " * 900 + "f(a)", "x" * 100_000])
    start = time.monotonic()
    for language in ("c", "cpp", "java", "javascript", "go", "rust", "php", "python", "ruby", "shell", "kotlin"):
        SymbolIndex([SourceFile("h", language, hostile)])
    assert time.monotonic() - start < 5


@pytest.mark.parametrize(
    ("language", "line"),
    [
        ("java", "public" + " " * 394),  # F6: modifier, then a run of spaces
        ("csharp", "public static" + " " * 380 + "x;"),
        ("kotlin", "a b() throws" + " " * 385 + "x;"),  # F6: the throws clause
        ("c", "typedef" + " " * 131 + "a$" * 131),  # F8: a word boundary at every character
    ],
)
def test_crafted_400_character_lines_index_in_linear_time(language: str, line: str) -> None:
    text = "\n".join([line] * 200)
    start = time.monotonic()
    SymbolIndex([SourceFile("h", language, text)])
    assert time.monotonic() - start < 2


def test_jvm_and_typedef_definitions_still_match() -> None:
    java = (
        "public class A {\n"
        "    @Override public static Map<String, Integer> build(int a,\n"
        "    public List<String> names(int a) throws IOException, Foo {\n"
        "    void run() throws Exception {\n"
        "}\n"
    )
    index = SymbolIndex([SourceFile("A.java", "java", java)])
    assert [index.lookup(n)[0].start_line for n in ("A", "build", "names", "run")] == [1, 2, 3, 4]
    c = "typedef unsigned long size_type;\n  typedef  struct node   node_t  ;\ntypedef int (*fp)(int);\n"
    index = SymbolIndex([SourceFile("a.h", "c", c)])
    assert len(index) == 2 and index.lookup("node_t")[0].start_line == 2
