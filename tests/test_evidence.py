"""Tests for araxy.evidence: quotes must exist in the named file, lines get corrected."""
from __future__ import annotations

from araxy.evidence import verify_all, verify_evidence
from araxy.types import Evidence, Unit

APP = """import subprocess
from flask import request


def run():
    name = request.args.get("name")
    cmd = "ls " + name
    subprocess.run(cmd, shell=True)
    return "ok"


def other():
    x = 1
    return x
"""

FILES = {"app.py": APP}


def ev(quote: str, line: int, file: str = "app.py") -> Evidence:
    return Evidence(file=file, line=line, quote=quote)


def one(text: str, name: str = "app.py") -> dict[str, str]:
    """A single-file repo under the default path used by ev()."""
    return {name: text}


# --- exact and shifted ---------------------------------------------------------------------


def test_exact_quote_on_cited_line() -> None:
    got = verify_evidence(ev("subprocess.run(cmd, shell=True)", 8), FILES)
    assert got == Evidence("app.py", 8, "subprocess.run(cmd, shell=True)")


def test_exact_whole_line_with_indentation() -> None:
    got = verify_evidence(ev("    subprocess.run(cmd, shell=True)", 8), FILES)
    assert got is not None and got.line == 8


def test_substring_of_line_matches_and_returns_real_line() -> None:
    got = verify_evidence(ev("shell=True", 8), FILES)
    assert got == Evidence("app.py", 8, "subprocess.run(cmd, shell=True)")


def test_shifted_line_is_corrected_forward() -> None:
    got = verify_evidence(ev("subprocess.run(cmd, shell=True)", 5), FILES)
    assert got is not None and got.line == 8


def test_shifted_line_is_corrected_backward() -> None:
    got = verify_evidence(ev('cmd = "ls " + name', 12), FILES)
    assert got is not None and got.line == 7
    assert got.quote == 'cmd = "ls " + name'


def test_match_outside_window_found_in_whole_file() -> None:
    padded = "\n".join(["# pad"] * 50) + "\nos.system(user_cmd)\n"
    got = verify_evidence(ev("os.system(user_cmd)", 1), one(padded), window=3)
    assert got is not None and got.line == 51


def test_window_zero_still_searches_whole_file() -> None:
    got = verify_evidence(ev("subprocess.run(cmd", 1), FILES, window=0)
    assert got is not None and got.line == 8


def test_negative_window_is_harmless() -> None:
    got = verify_evidence(ev("subprocess.run(cmd", 1), FILES, window=-5)
    assert got is not None and got.line == 8


def test_cited_line_preferred_over_earlier_identical_line() -> None:
    text = "eval(data)\nfoo()\nbar()\neval(data)\n"
    got = verify_evidence(ev("eval(data)", 4), one(text))
    assert got is not None and got.line == 4


def test_nearest_of_several_matches_wins() -> None:
    lines = ["noise"] * 40
    lines[2] = "danger(x)"
    lines[29] = "danger(x)"
    text = "\n".join(lines)
    got = verify_evidence(ev("danger(x)", 25), one(text), window=2)
    assert got is not None and got.line == 30


def test_tie_between_equal_distance_picks_earlier_line() -> None:
    text = "danger(x)\nnoise\ndanger(x)\n"
    got = verify_evidence(ev("danger(x)", 2), one(text))
    assert got is not None and got.line == 1


def test_tie_outside_window_picks_earlier_line() -> None:
    lines = ["noise"] * 21
    lines[0] = "danger(x)"
    lines[20] = "danger(x)"
    got = verify_evidence(ev("danger(x)", 11), one("\n".join(lines)), window=2)
    assert got is not None and got.line == 1


def test_cited_line_out_of_range_searches_file() -> None:
    assert verify_evidence(ev("return \"ok\"", 9999), FILES).line == 9  # type: ignore[union-attr]
    assert verify_evidence(ev("return \"ok\"", -3), FILES).line == 9  # type: ignore[union-attr]
    assert verify_evidence(ev("return \"ok\"", 0), FILES).line == 9  # type: ignore[union-attr]


# --- normalisation -------------------------------------------------------------------------


def test_whitespace_mangled_quote_matches() -> None:
    got = verify_evidence(ev("  subprocess.run(cmd,    shell=True)  \t", 8), FILES)
    assert got is not None and got.line == 8


def test_tabs_in_source_match_spaces_in_quote() -> None:
    text = "def f():\n\tos.system(\t\tcmd )\n"
    got = verify_evidence(ev("os.system( cmd )", 2), one(text))
    assert got == Evidence("app.py", 2, "os.system(\t\tcmd )")


def test_whitespace_inside_tokens_is_not_ignored() -> None:
    # Collapsing runs of whitespace is fine; inventing whitespace where there is none is not.
    assert verify_evidence(ev("subprocess.run(cmd,shell=True)", 8), FILES) is None


def test_line_number_prefix_is_stripped() -> None:
    got = verify_evidence(ev("8| subprocess.run(cmd, shell=True)", 8), FILES)
    assert got is not None and got.line == 8


def test_padded_line_number_prefix_from_unit_numbered() -> None:
    unit = Unit(file="app.py", language="python", start_line=5, end_line=10,
                text="\n".join(APP.splitlines()[4:10]))
    numbered = unit.numbered().splitlines()
    quote = next(line for line in numbered if "shell=True" in line)
    got = verify_evidence(ev(quote, 8), FILES)
    assert got is not None and got.line == 8


def test_prefix_variants() -> None:
    for quote in ("  8|subprocess.run(cmd", "8 | subprocess.run(cmd", "008|   subprocess.run(cmd"):
        got = verify_evidence(ev(quote, 8), FILES)
        assert got is not None and got.line == 8, quote


def test_wrong_line_number_in_prefix_is_ignored() -> None:
    got = verify_evidence(ev("3| subprocess.run(cmd, shell=True)", 3), FILES)
    assert got is not None and got.line == 8


def test_crlf_file() -> None:
    text = APP.replace("\n", "\r\n")
    got = verify_evidence(ev("subprocess.run(cmd, shell=True)", 8), {"app.py": text})
    assert got == Evidence("app.py", 8, "subprocess.run(cmd, shell=True)")


def test_case_is_significant() -> None:
    assert verify_evidence(ev("SUBPROCESS.RUN(cmd, shell=True)", 8), FILES) is None


# --- multi-line ----------------------------------------------------------------------------


def test_multiline_quote_reports_first_non_blank_line() -> None:
    quote = '\n\n    cmd = "ls " + name\n    subprocess.run(cmd, shell=True)\n'
    got = verify_evidence(ev(quote, 7), FILES)
    assert got == Evidence("app.py", 7, 'cmd = "ls " + name')


def test_multiline_numbered_quote() -> None:
    quote = ' 7| cmd = "ls " + name\n 8| subprocess.run(cmd, shell=True)'
    got = verify_evidence(ev(quote, 7), FILES)
    assert got is not None and got.line == 7


def test_multiline_with_blank_prefixed_first_line() -> None:
    quote = " 9| \n10|     \n12| def other():"
    got = verify_evidence(ev(quote, 9), FILES)
    assert got is not None and got.line == 12 and got.quote == "def other():"


def test_multiline_invented_first_line_fails() -> None:
    quote = "os.system(name)\nsubprocess.run(cmd, shell=True)"
    assert verify_evidence(ev(quote, 8), FILES) is None


# --- invented, short, unknown ---------------------------------------------------------------


def test_invented_quote_is_rejected() -> None:
    assert verify_evidence(ev("os.system(request.args['cmd'])", 8), FILES) is None


def test_quote_spanning_two_lines_joined_on_one_line_fails() -> None:
    quote = 'cmd = "ls " + name subprocess.run(cmd, shell=True)'
    assert verify_evidence(ev(quote, 7), FILES) is None


def test_very_short_quotes_never_match() -> None:
    for quote in ("", "   ", "x", "x =", "ok\"", "8| x", "a b c", "\n\n", "12|", "7| ) ;"):
        assert verify_evidence(ev(quote, 13), FILES) is None, repr(quote)


def test_four_non_space_characters_is_enough() -> None:
    assert verify_evidence(ev("x = 1", 13), FILES) is None  # three non-space characters
    got = verify_evidence(ev("x = 1\n", 13), one("x = 10\n" * 20))
    assert got is None
    got = verify_evidence(ev("x = 10", 13), one("x = 10\n" * 20))
    assert got is not None and got.line == 13
    got = verify_evidence(ev("cmd,", 8), FILES)
    assert got is not None and got.line == 8


def test_unknown_file_returns_none() -> None:
    assert verify_evidence(ev("subprocess.run(cmd", 8, file="nope.py"), FILES) is None
    assert verify_evidence(ev("subprocess.run(cmd", 8), {}) is None


def test_quote_from_another_file_rejected() -> None:
    files = {"app.py": APP, "b.py": "print('hello world')\n"}
    assert verify_evidence(ev("print('hello world')", 1, file="app.py"), files) is None


def test_dot_slash_and_backslash_paths_resolve_to_key() -> None:
    files = {"src/app.py": APP}
    for path in ("./src/app.py", "src\\app.py", "././src/app.py"):
        got = verify_evidence(ev("shell=True", 8, file=path), files)
        assert got is not None and got.file == "src/app.py", path


def test_path_traversal_is_not_resolved() -> None:
    assert verify_evidence(ev("shell=True", 8, file="../app.py"), FILES) is None
    assert verify_evidence(ev("shell=True", 8, file="/etc/../app.py"), FILES) is None


def test_empty_file() -> None:
    assert verify_evidence(ev("anything here", 1), {"app.py": ""}) is None


# --- hostile input --------------------------------------------------------------------------


def test_regex_metacharacters_are_literal() -> None:
    text = "pattern = re.compile(r'.*(a|b)+$')\n"
    got = verify_evidence(ev("re.compile(r'.*(a|b)+$')", 1), one(text))
    assert got is not None and got.line == 1
    assert verify_evidence(ev(".*.*.*", 1), one(text)) is None


def test_non_string_quote_or_file_returns_none() -> None:
    assert verify_evidence(Evidence("app.py", 8, None), FILES) is None  # type: ignore[arg-type]
    assert verify_evidence(Evidence(None, 8, "shell=True"), FILES) is None  # type: ignore[arg-type]
    assert verify_evidence(Evidence(["app.py"], 8, "shell=True"), FILES) is None  # type: ignore[arg-type]


def test_non_int_line_searches_whole_file() -> None:
    for line in ("8", None, 8.0, True):
        got = verify_evidence(Evidence("app.py", line, "shell=True"), FILES)  # type: ignore[arg-type]
        assert got is not None and got.line == 8, repr(line)


def test_non_string_file_contents_returns_none() -> None:
    assert verify_evidence(ev("shell=True", 8), {"app.py": None}) is None  # type: ignore[dict-item]


def test_huge_quote_does_not_match() -> None:
    assert verify_evidence(ev("A" * 100_000, 1), FILES) is None


def test_unicode_and_nul_bytes() -> None:
    text = "name = 'café'\nbad\x00line = 1\n"
    files = one(text)
    assert verify_evidence(ev("name = 'café'", 1), files).line == 1  # type: ignore[union-attr]
    assert verify_evidence(ev("bad\x00line", 2), files).line == 2  # type: ignore[union-attr]
    # A visually similar quote with a different code point is not the same code.
    assert verify_evidence(ev("name = 'café'", 1), files) is None


def test_returned_quote_is_real_line_not_model_text() -> None:
    got = verify_evidence(ev("1| name = request.args", 99), FILES)
    assert got == Evidence("app.py", 6, 'name = request.args.get("name")')


# --- verify_all -----------------------------------------------------------------------------


def test_verify_all_keeps_corrects_and_drops() -> None:
    items = [
        ev("subprocess.run(cmd, shell=True)", 5),
        ev("os.system(x)", 8),
        ev('name = request.args.get("name")', 6),
        ev("x", 13),
        ev("shell=True", 8, file="ghost.py"),
    ]
    kept, dropped = verify_all(items, FILES)
    assert kept == [
        Evidence("app.py", 8, "subprocess.run(cmd, shell=True)"),
        Evidence("app.py", 6, 'name = request.args.get("name")'),
    ]
    assert dropped == [items[1], items[3], items[4]]


def test_verify_all_deduplicates_by_corrected_line_first_seen_order() -> None:
    items = [
        ev("shell=True", 8),
        ev('cmd = "ls "', 7),
        ev("subprocess.run(cmd, shell=True)", 3),  # same line as the first after correction
        ev("8| subprocess.run(cmd", 8),
        ev('cmd = "ls " + name', 7),
    ]
    kept, dropped = verify_all(items, FILES)
    assert [(e.file, e.line) for e in kept] == [("app.py", 8), ("app.py", 7)]
    assert dropped == []


def test_verify_all_same_line_number_different_files_kept() -> None:
    files = {"a.py": "danger(one)\n", "b.py": "danger(two)\n"}
    kept, dropped = verify_all([ev("danger(one)", 1, "a.py"), ev("danger(two)", 1, "b.py")], files)
    assert [(e.file, e.line) for e in kept] == [("a.py", 1), ("b.py", 1)]
    assert dropped == []


def test_verify_all_empty_and_generator() -> None:
    assert verify_all([], FILES) == ([], [])
    kept, dropped = verify_all((e for e in [ev("shell=True", 8)]), FILES)
    assert len(kept) == 1 and dropped == []


def test_verify_all_duplicate_invented_quotes_all_dropped() -> None:
    bad = ev("totally_made_up()", 1)
    kept, dropped = verify_all([bad, bad], FILES)
    assert kept == [] and dropped == [bad, bad]
