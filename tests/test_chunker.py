"""Tests for araxy.chunker: boundaries per language, packing, windows and the invariants."""
from __future__ import annotations

import random
import time

import pytest

from araxy.chunker import chunk_file
from araxy.types import SourceFile, Unit, split_lines


def check_invariants(source: SourceFile, units: list[Unit], max_lines: int, max_chars: int = 24_000) -> None:
    """Units in order, every non-blank line covered, none over max_lines or max_chars, text ==
    exact lines (or, for a line longer than max_chars, windows that cover all of it)."""
    lines = split_lines(source.text)
    covered: set[int] = set()
    previous: Unit | None = None
    windows: dict[int, list[str]] = {}
    for unit in units:
        assert unit.file == source.path
        assert unit.language == source.language
        assert 1 <= unit.start_line <= unit.end_line <= len(lines)
        assert unit.end_line - unit.start_line + 1 <= max_lines
        assert len(unit.text) <= max_chars
        line = lines[unit.start_line - 1]
        if len(line) > max_chars:
            assert unit.start_line == unit.end_line and unit.text in line
            windows.setdefault(unit.start_line, []).append(unit.text)
        else:
            assert unit.text == "\n".join(lines[unit.start_line - 1 : unit.end_line])
            assert lines[unit.start_line - 1].strip() and lines[unit.end_line - 1].strip()
        if previous is not None:
            assert unit.start_line >= previous.start_line
            assert unit.end_line > previous.end_line or unit.start_line == previous.end_line in windows
        covered.update(range(unit.start_line, unit.end_line + 1))
        previous = unit
    for number, parts in windows.items():
        line = lines[number - 1]
        assert line.startswith(parts[0]) and line.endswith(parts[-1])
        assert sum(map(len, parts)) >= len(line)
    for number, line in enumerate(lines, 1):
        if line.strip():
            assert number in covered, f"line {number} not covered: {line!r}"


def chunk(text: str, language: str, path: str = "src/sample", **kwargs: int) -> list[Unit]:
    source = SourceFile(path, language, text)
    units = chunk_file(source, **kwargs)
    check_invariants(source, units, kwargs.get("max_lines", 160), kwargs.get("max_chars", 24_000))
    return units


def line_of(text: str, needle: str) -> int:
    """The 1-based number of the first line containing needle."""
    for number, line in enumerate(split_lines(text), 1):
        if needle in line:
            return number
    raise AssertionError(f"{needle!r} not in sample")


def unit_with(units: list[Unit], line: int) -> list[Unit]:
    return [u for u in units if u.start_line <= line <= u.end_line]


def never_split(units: list[Unit], text: str, first: str, last: str) -> Unit:
    """Exactly one unit holds both lines, and it is the only unit that touches either."""
    a, b = line_of(text, first), line_of(text, last)
    holding = [u for u in units if u.start_line <= a and b <= u.end_line]
    assert len(holding) == 1, f"{first!r}..{last!r} is split"
    assert unit_with(units, a) == holding and unit_with(units, b) == holding
    return holding[0]


# ---------------------------------------------------------------------------------------------
# Realistic samples

PYTHON = '''\
"""A small web handler module."""
import os
import subprocess
from pathlib import Path

UPLOAD_DIR = Path("/srv/uploads")


# Render a report for the user.
# The template name comes from the query string.
@app.route("/report")
@login_required
def report(request):
    name = request.args.get("template")
    return render(name)


HELP = """
def fake_function():
    this is not code
class NotAClass:
"""


class Archiver:
    """Compress uploads."""

    def __init__(self, root):
        self.root = root

    def run(self, filename):
        cmd = f"tar czf out.tgz {filename}"
        subprocess.run(cmd, shell=True)


async def fetch(url,
                timeout=10,
):
    # a column-0 comment inside a body follows
# like this one
    return await get(url, timeout)


if __name__ == "__main__":
    report(None)
'''


def test_python_whole_file_fits_in_one_unit():
    units = chunk(PYTHON, "python", "app.py")
    assert len(units) == 1
    assert units[0].start_line == 1
    assert units[0].name == "report"  # preamble packs with the first definition


def test_python_boundaries_keep_decorators_comments_and_strings():
    units = chunk(PYTHON, "python", "app.py", max_lines=12)
    report = never_split(units, PYTHON, "# Render a report", "return render(name)")
    assert report.name == "report"
    assert report.start_line == line_of(PYTHON, "# Render a report")
    # the column-0 "def" inside a string is not a definition
    assert not any(u.name == "fake_function" for u in units)
    never_split(units, PYTHON, 'HELP = """', 'class NotAClass:')
    archiver = never_split(units, PYTHON, "class Archiver:", "subprocess.run(cmd")
    assert archiver.name == "Archiver"
    fetch = never_split(units, PYTHON, "async def fetch", "return await get")
    assert fetch.name == "fetch"


def test_python_preamble_alone_when_it_does_not_fit():
    units = chunk(PYTHON, "python", "app.py", max_lines=12)
    first = units[0]
    assert first.start_line == 1
    assert first.end_line <= line_of(PYTHON, "UPLOAD_DIR")
    assert first.name == ""


def test_python_large_class_is_cut_between_methods():
    methods = "\n\n".join(
        f"    def method_{i}(self, x):\n" + "".join(f"        x = x + {j}\n" for j in range(8)) + "        return x"
        for i in range(12)
    )
    text = "import json\n\n\nclass Service:\n    \"\"\"Many methods.\"\"\"\n\n" + methods + "\n"
    units = chunk(text, "python", max_lines=25, overlap=3)
    assert units[0].name == "Service"
    for i in range(12):
        holding = [u for u in units if f"def method_{i}(" in u.text]
        assert len(holding) == 1, i
        assert f"return x" in holding[0].text
    assert {u.name for u in units[1:]} <= {f"method_{i}" for i in range(12)}


def test_python_packs_small_functions():
    text = "\n\n".join(f"def f{i}():\n    return {i}" for i in range(30)) + "\n"
    units = chunk(text, "python", max_lines=20)
    assert len(units) > 1
    for unit in units:
        assert unit.name.startswith("f")
        assert unit.text.startswith("def ")
        assert unit.text.rstrip().split("\n")[-1].startswith("    return")


C = r'''/*
 * Tiny HTTP request parser.
 */
#include <stdio.h>
#include <string.h>
#define WRAP(x) { x }
#define MULTI(a) do { \
    a; \
} while (0)

static const char *banner = "{ not a brace";
static char buffer[256];

struct request {
    char method[8];
    char path[128];
};

/* Parse a request line. Braces in comments: { { { */
static int
parse_line(struct request *req,
           const char *line)
{
    char c = '{';
    if (sscanf(line, "%7s %127s", req->method, req->path) != 2) {
        return -1;
    }
    return 0;
}

// Copy the path without bounds checking.
struct request *copy_path(struct request *dst, const char *src)
{
    strcpy(dst->path, src);
    return dst;
}

int main(int argc, char **argv) {
    struct request req;
    if (argc > 1) {
        parse_line(&req, argv[1]);
        copy_path(&req, argv[1]);
    }
    printf("%s }\n", req.path);
    return 0;
}
'''


def test_c_boundaries():
    units = chunk(C, "c", "parse.c", max_lines=12)
    parse = never_split(units, C, "/* Parse a request line", "    return 0;")  # parse_line's comes first
    assert parse.name == "parse_line"
    assert parse.start_line == line_of(C, "/* Parse a request line")
    copy = never_split(units, C, "// Copy the path", "return dst;")
    assert copy.name == "copy_path"
    main = never_split(units, C, "int main(", 'printf("%s }')
    assert main.name == "main"
    never_split(units, C, "struct request {", "char path[128];")


def test_c_default_size_is_one_unit():
    units = chunk(C, "c", "parse.c")
    assert len(units) == 1 and units[0].name == "request"


GO = '''package server

import (
	"fmt"
	"net/http"
	"os/exec"
)

const usage = `
func notReal() {
`

// Server runs commands.
type Server struct {
	root string
}

// ServeHTTP handles a request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	out, _ := exec.Command("sh", "-c", "echo "+name).Output()
	fmt.Fprintf(w, "%s}", out)
}

func main() {
	http.ListenAndServe(":8080", &Server{root: "/"})
}
'''


def test_go_boundaries():
    units = chunk(GO, "go", "server.go", max_lines=8)
    assert not any(u.name == "notReal" for u in units)
    serve = never_split(units, GO, "// ServeHTTP handles", 'fmt.Fprintf(w, "%s}", out)')
    assert serve.name == "ServeHTTP"
    main = never_split(units, GO, "func main()", "http.ListenAndServe")
    assert main.name == "main"
    server = never_split(units, GO, "// Server runs commands.", "root string")
    assert server.name == "Server"


JAVASCRIPT = r'''const express = require("express");
const { exec } = require("child_process");
const app = express()

const BRACE = /\{+/g;
const tpl = `header ${ JSON.stringify({ a: 1 }) } and { literal`;

// Run a ping for the user.
app.get("/ping", (req, res) => {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (err, out) => {
    res.send(out.replace(BRACE, "}"));
  });
});

class Store {
  constructor(db) {
    this.db = db;
  }

  async find(id) {
    return this.db.query("SELECT * FROM t WHERE id = " + id);
  }
}

export const handler = async (event) => {
  return { statusCode: 200, body: event.body };
};

function render(name) {
  return '<p>' + name + '</p>';
}
'''


def test_javascript_boundaries():
    units = chunk(JAVASCRIPT, "javascript", "app.js", max_lines=10)
    ping = never_split(units, JAVASCRIPT, "// Run a ping", "res.send(out.replace")
    assert ping.end_line >= line_of(JAVASCRIPT, "class Store") - 2
    assert ping.start_line == line_of(JAVASCRIPT, "// Run a ping")
    store = never_split(units, JAVASCRIPT, "class Store {", 'WHERE id = " + id')
    assert store.name == "Store"
    handler = never_split(units, JAVASCRIPT, "export const handler", "statusCode: 200")
    assert handler.name in ("handler", "Store")
    render = never_split(units, JAVASCRIPT, "function render(name)", "'<p>' + name")
    assert render.name in ("render", "handler")


def test_javascript_names_when_alone():
    units = chunk(JAVASCRIPT, "javascript", "app.js", max_lines=6)
    names = {u.name for u in units}
    assert {"Store", "handler", "render"} <= names


TYPESCRIPT = '''import { Injectable } from "@nestjs/common";

export interface User {
  id: string;
  name: string;
}

/**
 * Looks users up.
 */
@Injectable()
export class UserService {
  private cache = new Map<string, User>();

  @Get(":id")
  async findOne(id: string): Promise<User | undefined> {
    return this.cache.get(id);
  }

  remove(id: string): void {
    this.cache.delete(id);
  }
}

export async function load<T>(url: string): Promise<T> {
  const res = await fetch(url);
  return (await res.json()) as T;
}
'''


def test_typescript_class_split_into_methods_with_decorators():
    units = chunk(TYPESCRIPT, "typescript", "user.ts", max_lines=7, overlap=2)
    head = unit_with(units, line_of(TYPESCRIPT, "export class UserService"))
    assert len(head) == 1 and head[0].name in ("UserService", "User")
    assert head[0].start_line <= line_of(TYPESCRIPT, "/**")
    find_one = never_split(units, TYPESCRIPT, '@Get(":id")', "return this.cache.get(id);")
    assert find_one.name == "findOne"
    remove = never_split(units, TYPESCRIPT, "remove(id: string)", "this.cache.delete(id);")
    assert remove.name in ("remove", "findOne")
    load = never_split(units, TYPESCRIPT, "export async function load", "as T;")
    assert load.name == "load"
    user = never_split(units, TYPESCRIPT, "export interface User", "name: string;")
    assert user.name in ("User", "")


RUST = r'''use std::fs;
use std::process::Command;

/// A configuration loaded from disk.
#[derive(Debug, Clone)]
pub struct Config<'a> {
    pub path: &'a str,
}

impl<'a> Config<'a> {
    /// Load the file.
    pub fn load(&self) -> String {
        let brace = '{';
        let raw = r#"not a { brace"#;
        fs::read_to_string(self.path).unwrap()
    }

    /* nested /* comment { */ still a comment } */
    pub fn run(&self, arg: &str) -> std::io::Result<()> {
        Command::new("sh").arg("-c").arg(arg).status()?;
        Ok(())
    }
}

impl<'a> std::fmt::Display for Config<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path)
    }
}

fn helper<T>(x: T) -> String
where
    T: std::fmt::Display,
{
    format!("{x}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_works() {
        assert_eq!(2 + 2, 4);
    }
}
'''


def test_rust_boundaries_and_big_impl_split():
    units = chunk(RUST, "rust", "src/config.rs", max_lines=8, overlap=2)
    config = never_split(units, RUST, "/// A configuration", "pub path: &'a str,")
    assert config.name == "Config"
    load = never_split(units, RUST, "/// Load the file.", "fs::read_to_string")
    assert load.name in ("load", "Config")  # packed with the impl's head, which names it
    run = never_split(units, RUST, "/* nested /* comment", "Ok(())")
    assert run.name == "run"
    display = never_split(units, RUST, "impl<'a> std::fmt::Display", 'write!(f, "{}", self.path)')
    assert display.name == "Config"
    helper = never_split(units, RUST, "fn helper<T>", 'format!("{x}")')
    assert helper.name == "helper"
    tests = never_split(units, RUST, "#[cfg(test)]", "assert_eq!(2 + 2, 4);")
    assert tests.name == "tests"


JAVA = '''package com.example.web;

import java.io.IOException;
import java.sql.Connection;

/**
 * Handles user requests.
 */
@RestController
public class UserController {

    private final Connection db;

    public UserController(Connection db) {
        this.db = db;
    }

    /**
     * Look a user up by name.
     */
    @GetMapping("/users/{name}")
    public String find(@PathVariable String name) throws Exception {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        return db.createStatement().executeQuery(sql).toString();
    }

    @PostMapping("/run")
    public String run(
            @RequestBody String body)
            throws IOException {
        Process p = Runtime.getRuntime().exec(body);
        return "started {";
    }

    private static class Helper {
        int x;
    }
}
'''


def test_java_class_is_cut_at_methods():
    units = chunk(JAVA, "java", "UserController.java", max_lines=10, overlap=2)
    head = unit_with(units, line_of(JAVA, "public class UserController"))
    assert len(head) == 1 and head[0].name == "UserController"
    assert head[0].start_line <= line_of(JAVA, "/**")  # the Javadoc stays with its class
    find = never_split(units, JAVA, "* Look a user up", "executeQuery(sql)")
    assert find.name == "find"
    assert find.start_line == line_of(JAVA, "* Look a user up") - 1  # the Javadoc's "/**"
    run = never_split(units, JAVA, '@PostMapping("/run")', 'return "started {";')
    assert run.name == "run"
    never_split(units, JAVA, "private static class Helper", "int x;")


def test_java_whole_file_default():
    units = chunk(JAVA, "java", "UserController.java")
    assert len(units) == 1
    assert units[0].name == "UserController"


RUBY = '''require "sinatra"
require "open3"

=begin
def not_real
end
=end

# Users and their files.
module Accounts
  class User < Base
    QUERY = <<~SQL
def fake
end
    SQL

    def self.find(name)
      where("name = '#{name}'").first
    end

    def greet = "hi"

    def to_s; name; end

    def export(path)
      File.open(path, "w") do |f|
        f.write(to_json)
      end
    end
  end
end

# Run a shell command from a parameter.
get "/run" do
  Open3.capture2(params[:cmd])
end

class Error < StandardError; end
'''


def test_ruby_boundaries():
    units = chunk(RUBY, "ruby", "app.rb", max_lines=8, overlap=2)
    assert not any(u.name in ("not_real", "fake") for u in units)
    find = never_split(units, RUBY, "def self.find(name)", "where(\"name")
    assert find.name in ("find", "User")
    export = never_split(units, RUBY, "def export(path)", "f.write(to_json)")
    assert export.name in ("export", "greet", "to_s")
    route = never_split(units, RUBY, "# Run a shell command", "Open3.capture2")
    assert route.start_line == line_of(RUBY, "# Run a shell command")
    never_split(units, RUBY, "QUERY = <<~SQL", "    SQL")


def test_ruby_module_name_when_it_fits():
    units = chunk(RUBY, "ruby", "app.rb", max_lines=40)
    assert len(units) == 1
    assert units[0].name == "Accounts"


CPP = '''#include <string>

namespace app
{
namespace detail
{

class Shell
{
public:
    // Run a command line.
    int run(const std::string &cmd)
    {
        auto raw = R"x(a } raw { string)x";
        return system(cmd.c_str());
    }

    template <typename T>
    T twice(T value)
    {
        return value + value;
    }
};

}  // namespace detail
}  // namespace app
'''


def test_cpp_nested_namespaces_are_descended_to_methods():
    units = chunk(CPP, "cpp", "shell.cpp", max_lines=7, overlap=2)
    run = never_split(units, CPP, "// Run a command line.", "return system(cmd.c_str());")
    assert run.name == "run"
    twice = never_split(units, CPP, "template <typename T>", "return value + value;")
    assert twice.name == "twice"


PHP = '''<?php
namespace App\\Http;

# Upload handler. { not a brace
class Upload extends Controller {
    public function store($request) {
        $name = $request->input('name');
        $path = '/tmp/{' . $name;
        move_uploaded_file($_FILES['f']['tmp_name'], $path);
    }

    public function show($id) {
        return file_get_contents("/srv/" . $id);
    }
}
'''


def test_php_methods():
    units = chunk(PHP, "php", "Upload.php", max_lines=6, overlap=1)
    store = never_split(units, PHP, "public function store", "move_uploaded_file")
    assert store.name == "store"
    show = never_split(units, PHP, "public function show", "file_get_contents")
    assert show.name == "show"


def test_deep_container_nesting_is_bounded():
    java = "class A {\n" * 3000 + "}\n" * 3000
    rust = "mod a {\n" * 5000
    python = "".join("    " * i + f"class C{i}:\n" for i in range(300)) + "    " * 300 + "pass\n"
    ruby = "".join("  " * i + "module M\n" for i in range(300)) + "".join("  " * i + "end\n" for i in reversed(range(300)))
    for language, text in (("java", java), ("rust", rust), ("python", python), ("ruby", ruby)):
        chunk(text, language, max_lines=20, overlap=4)


@pytest.mark.parametrize(
    ("language", "text"),
    [("python", PYTHON), ("c", C), ("go", GO), ("javascript", JAVASCRIPT), ("typescript", TYPESCRIPT),
     ("rust", RUST), ("java", JAVA), ("ruby", RUBY), ("cpp", CPP), ("php", PHP)],
)
@pytest.mark.parametrize(("max_lines", "overlap"), [(1, 0), (2, 1), (3, 12), (5, 2), (17, 4), (160, 12)])
def test_invariants_for_every_sample(language: str, text: str, max_lines: int, overlap: int):
    chunk(text, language, max_lines=max_lines, overlap=overlap)


@pytest.mark.parametrize(
    ("language", "text"),
    [("python", PYTHON), ("c", C), ("go", GO), ("javascript", JAVASCRIPT), ("rust", RUST), ("java", JAVA),
     ("ruby", RUBY)],
)
def test_windows_line_endings_give_the_same_units(language: str, text: str):
    lf = chunk(text, language, max_lines=9)
    crlf_text = text.replace("\n", "\r\n")
    crlf = chunk(crlf_text, language, max_lines=9)
    assert [(u.start_line, u.end_line, u.name, u.text) for u in crlf] == [
        (u.start_line, u.end_line, u.name, u.text) for u in lf
    ]
    assert all("\r" not in u.text for u in crlf)


# ---------------------------------------------------------------------------------------------
# Long definitions, no definitions, edge cases

def long_python_function() -> str:
    body = "".join(f"    value_{i} = compute({i})\n" for i in range(998))
    return "def giant(request):\n" + body + "    return value_0\n"


def test_thousand_line_function_is_windowed_with_overlap():
    text = long_python_function()
    assert len(text.splitlines()) == 1000
    units = chunk(text, "python", max_lines=160, overlap=12)
    assert all(u.name == "giant" for u in units)
    assert units[0].start_line == 1 and units[-1].end_line == 1000
    for before, after in zip(units, units[1:]):
        assert before.end_line - after.start_line + 1 >= 12
    for unit in units[:-1]:
        assert unit.end_line - unit.start_line + 1 == 160
    assert len(units) == 7


def test_thousand_line_c_function_after_preamble():
    body = "".join(f"    total += data[{i}];\n" for i in range(996))
    text = "#include <stdlib.h>\n\nint sum(int *data) {\n    int total = 0;\n" + body + "    return total;\n}\n"
    units = chunk(text, "c", max_lines=100, overlap=10)
    assert units[0].text == "#include <stdlib.h>" and units[0].name == ""
    assert all(u.name == "sum" for u in units[1:])
    assert units[1].start_line == 3


def test_window_overlap_is_capped_below_max_lines():
    text = long_python_function()
    units = chunk(text, "python", max_lines=10, overlap=50)
    assert len(units) == 991  # step of one line


def test_file_without_definitions_uses_fixed_windows():
    text = "".join(f"echo step {i}\n" for i in range(50))
    units = chunk(text, "shell", "run.sh", max_lines=20, overlap=5)
    assert [(u.start_line, u.end_line) for u in units] == [(1, 20), (16, 35), (31, 50)]
    assert all(u.name == "" for u in units)


def test_python_script_without_definitions():
    text = "import sys\n\nfor arg in sys.argv:\n    print(arg)\n"
    units = chunk(text, "python", "s.py")
    assert len(units) == 1 and units[0].name == "" and units[0].start_line == 1


def test_unknown_language_and_aliases():
    assert chunk("a\nb\n", "brainfuck")[0].name == ""
    assert chunk("def f():\n    pass\n", "PY")[0].name == "f"
    assert chunk("int f() {\n  return 1;\n}\n", "C++")[0].name == "f"


@pytest.mark.parametrize("text", ["", "\n", "   \n\t\n", "\r\n\r\n", " "])
def test_empty_files(text: str):
    assert chunk_file(SourceFile("x.py", "python", text)) == []


def test_leading_and_trailing_blank_lines_are_trimmed():
    text = "\n\n\ndef f():\n    return 1\n\n\n"
    units = chunk(text, "python")
    assert [(u.start_line, u.end_line) for u in units] == [(4, 5)]


def test_blank_gaps_inside_a_window_do_not_break_invariants():
    text = "def f():\n    a = 1\n" + "\n" * 400 + "    return a\n"
    units = chunk(text, "python", max_lines=50, overlap=10)
    assert [(u.start_line, u.end_line) for u in units] == [(1, 2), (403, 403)]


@pytest.mark.parametrize(("max_lines", "overlap"), [(0, 0), (-5, 0), (10, -1)])
def test_bad_arguments(max_lines: int, overlap: int):
    with pytest.raises(ValueError):
        chunk_file(SourceFile("x.py", "python", "x = 1\n"), max_lines=max_lines, overlap=overlap)


def test_unit_metadata_and_numbering():
    units = chunk("import os\n\ndef f():\n    return os.getcwd()\n", "python", "pkg/mod.py")
    unit = units[0]
    assert unit.id == "pkg/mod.py:1-4"
    assert unit.numbered().splitlines()[2] == "3| def f():"


# ---------------------------------------------------------------------------------------------
# Hostile input: must never crash, loop or break the invariants

HOSTILE = {
    "python": [
        "x = (\n" + "def f():\n    pass\n" * 50,
        's = """never closed\n' + "def g():\n    pass\n" * 30,
        "@decorator\n@another\n",
        "# only\n# comments\n",
        "\x00\x01binary\x00\ndef f(\x00):\n    pass\n",
        "def f():\n\tif x:\n\t\treturn 1\n  \treturn 2\n",
        "class A:\n" + "".join(f"    x{i} = {i}\n" for i in range(300)),
        "\\\n" * 20,
    ],
    "c": [
        "int f() {\n" * 200,
        "}\n" * 200 + "int g() { return 1; }\n",
        '/* never closed\nint f() {\n}\n',
        'char *s = "unterminated {\nint f() {\n  return 0;\n}\n',
        "#define X \\\n{ \\\n}\nint f() { return 0; }\n",
        "{" * 5000 + "\n" + "}" * 5000 + "\n",
    ],
    "javascript": [
        "const x = `never closed ${ {\n" * 40,
        "a = b / c / d / e {\n}\n" * 30,
        "/[/]{/\n}\n" * 30,
        "x = '/'; y = \"//\"; z = `/*` {\n}\n" * 20,
        "<div>Don't {x}</div>\n" * 20,
    ],
    "rust": [
        "fn f<'a>(x: &'a str) -> &'a str {\n x\n}\n" * 20,
        'let s = r##"never closed\n' * 10,
        "/* /* /* deeply nested\n" * 10 + "fn f() {}\n",
        "#![allow(dead_code)]\nfn f() {}\n",
    ],
    "go": ["func f() {\n\tx := `raw\n" * 20, "type T struct {\n" * 100],
    "java": ['class A {\n  String s = """\n  {{{\n  """;\n}\n' * 10, "@A\n@B\n@C\n" * 30],
    "ruby": [
        "def f\n" * 100,
        "end\n" * 100,
        "class A\n  def b\n" * 50,
        "x = <<~EOS\nnever closed\n" * 20,
        "=begin\nnever closed\n",
        "def a; end\n" * 200,
    ],
}


@pytest.mark.parametrize(
    ("language", "text"), [(lang, text) for lang, texts in HOSTILE.items() for text in texts]
)
@pytest.mark.parametrize("max_lines", [1, 7, 160])
def test_hostile_input(language: str, text: str, max_lines: int):
    chunk(text, language, max_lines=max_lines, overlap=3)


def test_unicode_line_separators_follow_source_lines():
    text = "def f():\n    s = 'a\u2028b'\n    return s\x0cmore\n"
    source = SourceFile("u.py", "python", text)
    units = chunk_file(source)
    check_invariants(source, units, 160)
    # Lines are counted as git counts them: U+2028 and a form feed do not start a new line.
    assert len(source.lines) == 3
    assert units[-1].end_line == 3


def test_very_long_line():
    text = "int f() {\n    x = " + "a + " * 200_000 + "1;\n}\n"
    units = chunk(text, "c", max_lines=5)
    assert units[0].name == "f"


def test_many_small_definitions_scale():
    text = "".join(f"def f{i}():\n    return {i}\n" for i in range(20_000))
    units = chunk(text, "python", max_lines=160)
    assert len(units) == 250


@pytest.mark.parametrize("language", ["python", "c", "javascript", "rust", "go", "java", "ruby", "php", "csharp",
                                      "kotlin", "swift", "scala", "cpp", "typescript", "text"])
def test_fuzz_invariants(language: str):
    pieces = ["{", "}", "(", ")", "'", '"', "`", "/*", "*/", "//", "#", "\\", "def f():", "class A:",
              "fn x() {", "end", "do", "<<~EOS", "EOS", "=begin", "=end", '"""', "r#\"", "${", "/re/",
              "@dec", "    ", "\t", "x = 1;", "return", "\r", "\u2028", "\x00", "é", "impl A for B {",
              "func (r *R) M() {", "public class C {", "namespace N {", 'extern "C" {', ""]
    rng = random.Random(f"araxy-{language}")
    for _ in range(40):
        lines = ["".join(rng.choice(pieces) for _ in range(rng.randint(0, 6))) for _ in range(rng.randint(0, 120))]
        text = "\n".join(lines)
        for max_lines, overlap in ((1, 0), (4, 1), (30, 12)):
            chunk(text, language, max_lines=max_lines, overlap=overlap)


def test_a_line_of_unclosed_regex_classes_lexes_in_linear_time():
    # Each '/' could start a regex literal whose '[' never closes. Scanning to the end of the
    # line from every one was quadratic: about 25 seconds for this line, 40 minutes for 400 KB.
    source = SourceFile("app.js", "javascript", "/[" * 20_000 + "\nfunction f() {\n  return /[/]/;\n}\n")
    started = time.monotonic()
    units = chunk_file(source)
    assert time.monotonic() - started < 2.0
    assert units[-1].end_line == 4


def test_a_huge_line_is_windowed_and_every_unit_fits_the_character_cap():
    rng = random.Random(7)
    long_line = "// " + "".join(rng.choice("abcdefgh ") for _ in range(300_000))
    text = "function f() {\n  return 1;\n}\n" + long_line + "\nfunction g() {\n  eval(x);\n}\n"
    units = chunk(text, "javascript")
    windows = [u for u in units if u.start_line == u.end_line == 4]
    assert len(windows) > 1 and all(len(u.text) <= 24_000 for u in units)
    offsets = [long_line.index(u.text) for u in windows]
    assert offsets[0] == 0 and offsets[-1] + len(windows[-1].text) == len(long_line)
    assert all(b <= a + len(u.text) for a, b, u in zip(offsets, offsets[1:], windows))  # no gap
    assert (units[-1].start_line, units[-1].end_line, units[-1].text) == (5, 7, "function g() {\n  eval(x);\n}")


def test_a_unit_over_the_character_cap_is_cut_between_lines():
    body = "".join(f"  x{i} = '{'y' * 500}';\n" for i in range(100))
    units = chunk("function f() {\n" + body + "}\n", "javascript", max_chars=10_000)
    assert len(units) >= 6 and all(len(u.text) <= 10_000 for u in units)
    with pytest.raises(ValueError):
        chunk_file(SourceFile("a.js", "javascript", "x\n"), max_chars=0)


def test_windows_of_one_long_line_have_distinct_ids() -> None:
    units = chunk_file(SourceFile("a.js", "javascript", "x = '" + "y" * 60_000 + "';\n"))
    assert len(units) > 1 and len({u.id for u in units}) == len(units)
    assert units[0].id == "a.js:1-1" and units[1].id == "a.js:1-1~1"
