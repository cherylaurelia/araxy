"""Tests for araxy.diff: parsing real `git diff` output, ref validation, and change matching."""
from __future__ import annotations

import os
import random
import subprocess
from pathlib import Path

import pytest

from araxy.diff import ChangedLines, git_diff, mark_introduced, parse_unified_diff, units_touching
from araxy.types import Evidence, Finding, Unit

# ---------------------------------------------------------------------------------------------
# helpers: a throwaway git repo in tmp_path, isolated from the user's git configuration


def _env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        HOME=str(home),
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.invalid",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.invalid",
        GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
        GIT_COMMITTER_DATE="2026-01-01T00:00:00Z",
    )
    return env


class Repo:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.env = _env(root.parent)
        root.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args], cwd=self.root, env=self.env, capture_output=True, timeout=30, check=True
        )
        return proc.stdout.decode("utf-8", "surrogateescape")

    def write(self, rel: str, content: str | bytes) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_bytes(content.encode("utf-8"))

    def commit(self, msg: str = "c") -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", msg)
        return self.git("rev-parse", "HEAD").strip()

    def diff(self, *args: str) -> str:
        return self.git("diff", "--no-color", "--no-ext-diff", *args)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path / "repo")


def lines(n: int, prefix: str = "line") -> str:
    return "".join(f"{prefix} {i}\n" for i in range(1, n + 1))


def both_contexts(repo: Repo, base: str, head: str, *extra: str) -> ChangedLines:
    """Parse the diff at -U0 and at default context, assert they agree, return the result."""
    zero = parse_unified_diff(repo.diff("--unified=0", *extra, base, head))
    default = parse_unified_diff(repo.diff(*extra, base, head))
    wide = parse_unified_diff(repo.diff("--unified=10", *extra, base, head))
    assert zero == default == wide
    return zero


# ---------------------------------------------------------------------------------------------
# parse_unified_diff on real git output


def test_new_file(repo: Repo) -> None:
    base = repo.commit("empty")
    repo.write("src/app.py", lines(5))
    head = repo.commit()
    assert both_contexts(repo, base, head) == {"src/app.py": [(1, 5)]}


def test_deleted_file_is_skipped(repo: Repo) -> None:
    repo.write("gone.py", lines(4))
    repo.write("kept.py", lines(2))
    base = repo.commit()
    (repo.root / "gone.py").unlink()
    repo.write("kept.py", lines(3))
    head = repo.commit()
    assert both_contexts(repo, base, head) == {"kept.py": [(3, 3)]}


def test_rename_with_edits_uses_new_path(repo: Repo) -> None:
    repo.write("old_name.py", lines(20))
    base = repo.commit()
    (repo.root / "old_name.py").unlink()
    text = lines(20).replace("line 7\n", "changed 7\n")
    repo.write("pkg/new_name.py", text + "appended\n")
    head = repo.commit()
    out = repo.diff("-M", base, head)
    assert "rename from old_name.py" in out
    assert both_contexts(repo, base, head, "-M") == {"pkg/new_name.py": [(7, 7), (21, 21)]}


def test_pure_rename_contributes_nothing(repo: Repo) -> None:
    repo.write("a.py", lines(10))
    base = repo.commit()
    (repo.root / "a.py").rename(repo.root / "b.py")
    head = repo.commit()
    assert "rename to b.py" in repo.diff("-M", base, head)
    assert both_contexts(repo, base, head, "-M") == {}


def test_several_hunks(repo: Repo) -> None:
    repo.write("f.py", lines(40))
    base = repo.commit()
    new = lines(40).split("\n")
    new[2] = "changed 3"  # line 3 modified
    new[14:16] = ["changed 15", "changed 16"]  # lines 15-16 modified
    new[29:29] = ["inserted a", "inserted b"]  # inserted before old line 30 -> new 30-31
    del new[35]  # old line 34 (now index 35 after insert) deleted
    repo.write("f.py", "\n".join(new))
    head = repo.commit()
    zero = repo.diff("--unified=0", base, head)
    assert zero.count("\n@@ ") >= 4
    assert both_contexts(repo, base, head) == {"f.py": [(3, 3), (15, 16), (30, 31)]}


def test_adjacent_ranges_are_merged_and_sorted(repo: Repo) -> None:
    repo.write("f.py", lines(10))
    base = repo.commit()
    new = lines(10).split("\n")
    new[4] = "x5"
    new[5] = "x6"
    new[0] = "x1"
    repo.write("f.py", "\n".join(new))
    head = repo.commit()
    assert both_contexts(repo, base, head) == {"f.py": [(1, 1), (5, 6)]}


def test_pure_deletion_contributes_nothing(repo: Repo) -> None:
    repo.write("f.py", lines(10))
    base = repo.commit()
    repo.write("f.py", lines(10).replace("line 4\nline 5\n", ""))
    head = repo.commit()
    assert both_contexts(repo, base, head) == {}


def test_file_with_spaces_in_name(repo: Repo) -> None:
    base = repo.commit("empty")
    repo.write("my dir/my file.py", lines(3))
    repo.write("trailing b/ x.py", lines(1))
    head = repo.commit()
    out = repo.diff(base, head)
    assert "+++ b/my dir/my file.py" in out
    assert both_contexts(repo, base, head) == {
        "my dir/my file.py": [(1, 3)],
        "trailing b/ x.py": [(1, 1)],
    }


def test_quoted_paths(repo: Repo) -> None:
    base = repo.commit("empty")
    names = ["café.py", 'quo"te.py', "tab\there.py", "back\\slash.py"]
    for name in names:
        repo.write(name, lines(2))
    head = repo.commit()
    out = repo.diff(base, head)
    assert '+++ "b/caf\\303\\251.py"' in out
    assert both_contexts(repo, base, head) == {name: [(1, 2)] for name in names}


def test_binary_file_is_skipped(repo: Repo) -> None:
    repo.write("img.bin", bytes(range(256)) * 4)
    repo.write("code.py", lines(1))
    base = repo.commit()
    repo.write("img.bin", bytes(reversed(range(256))) * 4 + b"\x00+++ b/evil\n")
    repo.write("new.bin", b"\x00\x01\x02")
    repo.write("code.py", lines(2))
    head = repo.commit()
    out = repo.diff(base, head)
    assert "Binary files" in out
    assert both_contexts(repo, base, head) == {"code.py": [(2, 2)]}
    assert parse_unified_diff(repo.diff("--binary", base, head)) == {"code.py": [(2, 2)]}


def test_no_newline_at_end_of_file(repo: Repo) -> None:
    repo.write("f.py", "a\nb\nc")
    base = repo.commit()
    repo.write("f.py", "a\nb\nC")
    head = repo.commit()
    assert "\\ No newline at end of file" in repo.diff(base, head)
    assert both_contexts(repo, base, head) == {"f.py": [(3, 3)]}


def test_newline_added_at_end_of_file(repo: Repo) -> None:
    repo.write("f.py", "a\nb")
    base = repo.commit()
    repo.write("f.py", "a\nb\nc\n")
    head = repo.commit()
    assert both_contexts(repo, base, head) == {"f.py": [(2, 3)]}


def test_no_prefix(repo: Repo) -> None:
    repo.write("b/inner.py", lines(3))
    repo.write("x.py", lines(3))
    base = repo.commit()
    repo.write("b/inner.py", lines(4))
    repo.write("x.py", lines(3).replace("line 2", "two"))
    repo.write("b/new.py", lines(1))
    head = repo.commit()
    out = repo.diff("--no-prefix", base, head)
    assert "+++ b/inner.py" in out  # the real directory is called b
    expected = {"b/inner.py": [(4, 4)], "b/new.py": [(1, 1)], "x.py": [(2, 2)]}
    assert both_contexts(repo, base, head, "--no-prefix") == expected
    assert both_contexts(repo, base, head) == expected


def test_content_that_looks_like_headers(repo: Repo) -> None:
    """Removed `-- x` lines read as `--- x`, added `++ y` as `+++ y`; hunk counts must win."""
    repo.write("q.sql", "-- comment\nselect 1;\n-- other\n")
    repo.write("other.py", lines(2))
    base = repo.commit()
    repo.write("q.sql", "++ b/fake.py\nselect 1;\n@@ -1 +1 @@\ndiff --git a/x b/x\n")
    repo.write("other.py", lines(3))
    head = repo.commit()
    out = repo.diff("--unified=0", base, head)
    assert "\n--- comment\n" in out and "\n+++ b/fake.py\n" in out
    assert both_contexts(repo, base, head) == {
        "q.sql": [(1, 1), (3, 4)],
        "other.py": [(3, 3)],
    }


def test_mode_change_and_empty_new_file(repo: Repo) -> None:
    repo.write("run.sh", "echo hi\n")
    base = repo.commit()
    (repo.root / "run.sh").chmod(0o755)
    repo.write("empty.py", "")
    head = repo.commit()
    out = repo.diff(base, head)
    assert "new mode" in out and "empty.py" in out
    assert both_contexts(repo, base, head) == {}


def test_crlf_content(repo: Repo) -> None:
    repo.write("w.txt", "a\r\nb\r\n")
    base = repo.commit()
    repo.write("w.txt", "a\r\nB\r\nc\r\n")
    head = repo.commit()
    assert both_contexts(repo, base, head) == {"w.txt": [(2, 3)]}


def test_unusual_line_separators_in_content(repo: Repo) -> None:
    """\\x0b, \\x0c, \\x1c and U+2028 must not split diff lines (str.splitlines would)."""
    repo.write("f.py", "a\nb\n")
    base = repo.commit()
    repo.write("f.py", "a\nb\x0bx\x0cy\x1cz w\nc\n")
    head = repo.commit()
    assert both_contexts(repo, base, head) == {"f.py": [(2, 3)]}


def test_many_files_mixed(repo: Repo) -> None:
    repo.write("keep.py", lines(5))
    repo.write("drop.py", lines(5))
    repo.write("mv.py", lines(30))
    base = repo.commit()
    repo.write("keep.py", lines(5).replace("line 5", "five"))
    (repo.root / "drop.py").unlink()
    (repo.root / "mv.py").unlink()
    repo.write("moved/mv.py", lines(30).replace("line 1\n", "first\n"))
    repo.write("added.py", lines(2))
    head = repo.commit()
    assert both_contexts(repo, base, head, "-M") == {
        "keep.py": [(5, 5)],
        "moved/mv.py": [(1, 1)],
        "added.py": [(1, 2)],
    }


@pytest.mark.parametrize("seed", range(12))
def test_random_edits_are_consistent(repo: Repo, seed: int) -> None:
    """Random edits: the numstat count matches, and unchanged new lines are a subsequence of old."""
    rng = random.Random(seed)
    old = [f"l{i} {rng.random():.6f}" for i in range(rng.randint(0, 80))]
    repo.write("r.py", "".join(x + "\n" for x in old))
    base = repo.commit()
    new = list(old)
    for _ in range(rng.randint(1, 15)):
        op = rng.choice(["ins", "del", "mod"])
        pos = rng.randint(0, len(new))
        if op == "ins" or not new:
            new[pos:pos] = [f"new {rng.random():.6f}" for _ in range(rng.randint(1, 4))]
        elif op == "del":
            del new[min(pos, len(new) - 1)]
        else:
            new[min(pos, len(new) - 1)] = f"mod {rng.random():.6f}"
    repo.write("r.py", "".join(x + "\n" for x in new))
    head = repo.commit()
    changed = both_contexts(repo, base, head)
    ranges = changed.get("r.py", [])
    numstat = repo.git("diff", "--numstat", base, head).split()
    added = int(numstat[0]) if numstat else 0
    assert sum(e - s + 1 for s, e in ranges) == added
    for (s1, e1), (s2, _) in zip(ranges, ranges[1:]):
        assert s1 <= e1 < s2 - 1  # sorted, merged, not adjacent
    marked = {n for s, e in ranges for n in range(s, e + 1)}
    assert all(1 <= n <= len(new) for n in marked)
    kept = iter(old)
    assert all(any(line == o for o in kept) for i, line in enumerate(new, 1) if i not in marked)


# ---------------------------------------------------------------------------------------------
# parse_unified_diff on hand-written and hostile input


def test_empty_and_garbage() -> None:
    assert parse_unified_diff("") == {}
    assert parse_unified_diff("hello\nworld\n+++ \n@@ nonsense @@\n+x\n") == {}
    assert parse_unified_diff("\x00\x01" * 1000) == {}


def test_plain_unified_diff_without_git_header() -> None:
    text = (
        "--- a/x.c\t2026-01-01 00:00:00\n"
        "+++ b/x.c\t2026-01-02 00:00:00\n"
        "@@ -1,2 +1,3 @@\n"
        " one\n"
        "+two\n"
        " three\n"
        "--- orig/y.c\n"
        "+++ y.c\n"
        "@@ -0,0 +1 @@\n"
        "+new\n"
    )
    assert parse_unified_diff(text) == {"x.c": [(2, 2)], "y.c": [(1, 1)]}


def test_hunk_without_file_header_is_ignored() -> None:
    assert parse_unified_diff("@@ -1 +1 @@\n-a\n+b\n") == {}


def test_truncated_hunk_keeps_what_was_seen() -> None:
    text = "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1,1 +1,50 @@\n+a\n+b\n"
    assert parse_unified_diff(text) == {"f": [(1, 2)]}


def test_overlong_counts_after_hunk_end_do_not_swallow_next_file() -> None:
    text = (
        "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1,0 +1,3 @@\n+a\n"
        "diff --git a/g b/g\n--- a/g\n+++ b/g\n@@ -5,0 +6 @@\n+z\n"
    )
    assert parse_unified_diff(text) == {"f": [(1, 1)], "g": [(6, 6)]}


def test_hostile_hunk_numbers() -> None:
    huge = "9" * 5000
    text = f"--- a/f\n+++ b/f\n@@ -1 +{huge} @@\n+x\n@@ -0,0 +0,2 @@\n+y\n+z\n"
    assert parse_unified_diff(text) == {}


def test_dev_null_new_side_and_empty_path() -> None:
    text = "--- a/f\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n--- a/g\n+++ \n@@ -0,0 +1 @@\n+c\n"
    assert parse_unified_diff(text) == {}


def test_quoted_path_with_octal_and_escapes() -> None:
    text = '--- /dev/null\n+++ "b/d\\303\\251j\\303\\240 \\"vu\\"\\\\.py"\n@@ -0,0 +1 @@\n+x\n'
    assert parse_unified_diff(text) == {'déjà "vu"\\.py': [(1, 1)]}


def test_crlf_diff_headers() -> None:
    text = "--- a/f\r\n+++ b/f\r\n@@ -1 +1,2 @@\r\n a\r\n+b\r\n"
    assert parse_unified_diff(text) == {"f": [(2, 2)]}


def test_same_file_twice_is_merged() -> None:
    one = "--- a/f\n+++ b/f\n@@ -0,0 +5,2 @@\n+a\n+b\n"
    two = "--- a/f\n+++ b/f\n@@ -0,0 +1,4 @@\n+a\n+b\n+c\n+d\n"
    assert parse_unified_diff(one + two) == {"f": [(1, 6)]}


def test_large_diff() -> None:
    body = "".join(f"--- a/f{i}\n+++ b/f{i}\n@@ -0,0 +1,3 @@\n+a\n+b\n+c\n" for i in range(5000))
    out = parse_unified_diff(body)
    assert len(out) == 5000 and out["f4999"] == [(1, 3)]


# ---------------------------------------------------------------------------------------------
# git_diff


@pytest.fixture
def branched(repo: Repo) -> tuple[Repo, str]:
    """main has a commit after the branch point; feature edits f.py."""
    repo.write("f.py", lines(10))
    repo.write("main_only.py", lines(1))
    base = repo.commit("base")
    repo.git("checkout", "-q", "-b", "feature")
    repo.write("f.py", lines(10).replace("line 4", "four"))
    repo.write("feat file.py", lines(2))
    repo.commit("feature")
    repo.git("checkout", "-q", "main")
    repo.write("main_only.py", lines(5))
    repo.commit("main moves on")
    repo.git("checkout", "-q", "feature")
    return repo, base


def test_git_diff_three_dot_uses_merge_base(branched: tuple[Repo, str]) -> None:
    repo, _ = branched
    out = git_diff(repo.root, "main")
    assert "@@ -4 +4 @@" in out  # --unified=0
    assert "\x1b[" not in out
    assert parse_unified_diff(out) == {"f.py": [(4, 4)], "feat file.py": [(1, 2)]}
    assert git_diff(str(repo.root), "main", "feature") == out


def test_git_diff_ignores_hostile_config(branched: tuple[Repo, str]) -> None:
    repo, _ = branched
    repo.git("config", "diff.noprefix", "true")
    repo.git("config", "color.ui", "always")
    repo.git("config", "core.quotePath", "false")
    repo.write(".gitattributes", "*.py diff=evil\n")
    marker = repo.root.parent / "textconv-ran"
    repo.git("config", "diff.evil.textconv", f"touch {marker}; cat")
    out = git_diff(repo.root, "main")
    assert parse_unified_diff(out) == {"f.py": [(4, 4)], "feat file.py": [(1, 2)]}
    assert not marker.exists()


def test_git_diff_no_changes(repo: Repo) -> None:
    repo.write("f.py", lines(1))
    repo.commit()
    assert git_diff(repo.root, "HEAD") == ""


@pytest.mark.parametrize(
    "bad",
    [
        "--output=/tmp/x",
        "-p",
        "-",
        "",
        "main --output=x",
        "a\tb",
        "a\nb",
        "a\rb",
        "x\x00y",
        "x\x1b[0m",
        "x\x7f",
        "x y",
        "x y",
    ],
)
def test_git_diff_rejects_bad_refs(branched: tuple[Repo, str], bad: str) -> None:
    repo, _ = branched
    with pytest.raises(ValueError):
        git_diff(repo.root, bad)
    with pytest.raises(ValueError):
        git_diff(repo.root, "main", bad)


def test_git_diff_output_option_cannot_write_file(branched: tuple[Repo, str]) -> None:
    repo, _ = branched
    target = repo.root.parent / "x"
    for bad in (f"--output={target}", f"-o{target}"):
        with pytest.raises(ValueError):
            git_diff(repo.root, bad)
        with pytest.raises(ValueError):
            git_diff(repo.root, "main", bad)
    assert not target.exists()


def test_git_diff_unknown_ref_raises_with_stderr(repo: Repo) -> None:
    repo.write("f.py", lines(1))
    repo.commit()
    with pytest.raises(RuntimeError) as info:
        git_diff(repo.root, "no-such-branch")
    assert "no-such-branch" in str(info.value)


def test_git_diff_ref_that_names_a_file_is_not_a_path(repo: Repo) -> None:
    repo.write("f.py", lines(1))
    repo.commit()
    with pytest.raises(RuntimeError):
        git_diff(repo.root, "f.py")


def test_git_diff_not_a_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    with pytest.raises(RuntimeError):
        git_diff(plain, "main")


def test_git_diff_missing_root(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError):
        git_diff(tmp_path / "does-not-exist", "main")


# ---------------------------------------------------------------------------------------------
# units_touching and mark_introduced


def unit(file: str, start: int, end: int) -> Unit:
    return Unit(file=file, language="python", start_line=start, end_line=end, text="x\n" * (end - start + 1))


def finding(file: str, line: int, end: int, evidence: list[Evidence] | None = None) -> Finding:
    return Finding(
        id="F1", title="t", cwe="CWE-78", severity="high", confidence=0.9, file=file, line=line,
        end_line=end, description="d", impact="i", reproduction="r", fix="f", evidence=evidence or [],
    )


CHANGED: ChangedLines = {"a.py": [(5, 7), (20, 20)], "b.py": [(1, 1)]}


def test_units_touching_overlap_rules() -> None:
    units = [
        unit("a.py", 1, 4),  # ends just before
        unit("a.py", 1, 5),  # touches first line of range
        unit("a.py", 7, 10),  # starts on last line of range
        unit("a.py", 8, 19),  # between ranges
        unit("a.py", 6, 6),  # inside
        unit("a.py", 1, 100),  # covers everything
        unit("c.py", 1, 100),  # unchanged file
        unit("b.py", 1, 1),
        unit("a.py", 20, 25),
    ]
    got = units_touching(units, CHANGED)
    assert got == [units[1], units[2], units[4], units[5], units[7], units[8]]


def test_units_touching_empty() -> None:
    assert units_touching([], CHANGED) == []
    assert units_touching([unit("a.py", 1, 10)], {}) == []


def test_mark_introduced() -> None:
    inside = finding("a.py", 6, 6)
    outside = finding("a.py", 10, 12)
    spanning = finding("a.py", 1, 30)
    by_evidence = finding("a.py", 30, 31, [Evidence("a.py", 40, "q"), Evidence("a.py", 20, "q")])
    other_file_evidence = finding("z.py", 1, 1, [Evidence("b.py", 1, "q")])
    evidence_miss = finding("a.py", 30, 31, [Evidence("b.py", 2, "q"), Evidence("a.py", 8, "q")])
    reversed_range = finding("a.py", 21, 19)
    unchanged_file = finding("c.py", 5, 6)
    unchanged_file.introduced_by_change = True
    all_findings = [
        inside, outside, spanning, by_evidence, other_file_evidence, evidence_miss,
        reversed_range, unchanged_file,
    ]
    mark_introduced(all_findings, CHANGED)
    assert [f.introduced_by_change for f in all_findings] == [
        True, False, True, True, True, False, True, False,
    ]


def test_mark_introduced_end_to_end(branched: tuple[Repo, str]) -> None:
    repo, _ = branched
    changed = parse_unified_diff(git_diff(repo.root, "main"))
    new = finding("f.py", 4, 4)
    old = finding("f.py", 9, 9)
    mark_introduced([new, old], changed)
    assert new.introduced_by_change is True and old.introduced_by_change is False
