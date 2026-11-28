"""Tests for araxy.scope: the one place that decides what a scan may read."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from araxy.scope import Scope, ScopeError


@pytest.fixture
def root(tmp_path: Path) -> Path:
    base = tmp_path / "root"
    (base / "pkg").mkdir(parents=True)
    (base / "pkg" / "a.py").write_text("print('a')\n")
    (tmp_path / "secret.txt").write_text("outside\n")
    return base


def test_root_is_resolved(root: Path) -> None:
    scope = Scope(str(root / "pkg" / ".."))
    assert scope.root == root.resolve()


@pytest.mark.parametrize("bad", ["missing", "pkg/a.py"])
def test_root_must_be_an_existing_directory(root: Path, bad: str) -> None:
    with pytest.raises(ScopeError):
        Scope(root / bad)


def test_root_rejects_empty_and_nul() -> None:
    with pytest.raises(ScopeError):
        Scope("")
    with pytest.raises(ScopeError):
        Scope("a\x00b")


def test_resolve_inside(root: Path) -> None:
    scope = Scope(root)
    assert scope.resolve("pkg/a.py") == (root / "pkg" / "a.py").resolve()
    assert scope.resolve("pkg/not-yet.py") == (root / "pkg" / "not-yet.py").resolve()


@pytest.mark.parametrize(
    "bad",
    ["/etc/passwd", "../secret.txt", "pkg/../../secret.txt", "pkg/..", "..\\secret.txt", "\\\\server\\share", "C:\\x",
     "a\x00b"],
)
def test_resolve_refuses_escapes(root: Path, bad: str) -> None:
    with pytest.raises(ScopeError):
        Scope(root).resolve(bad)


def test_resolve_refuses_symlink_out(root: Path, tmp_path: Path) -> None:
    (root / "link.txt").symlink_to(tmp_path / "secret.txt")
    (root / "dirlink").symlink_to(tmp_path, target_is_directory=True)
    scope = Scope(root)
    with pytest.raises(ScopeError):
        scope.resolve("link.txt")
    with pytest.raises(ScopeError):
        scope.resolve("dirlink/secret.txt")


def test_symlink_inside_is_allowed(root: Path) -> None:
    (root / "alias.py").symlink_to(root / "pkg" / "a.py")
    assert Scope(root).resolve("alias.py") == (root / "pkg" / "a.py").resolve()


def test_contains(root: Path, tmp_path: Path) -> None:
    scope = Scope(root)
    assert scope.contains("pkg/a.py")
    assert scope.contains(root / "pkg")
    assert scope.contains(root)
    assert not scope.contains(tmp_path / "secret.txt")
    assert not scope.contains("../secret.txt")
    assert not scope.contains("x\x00y")


def test_sibling_with_common_prefix_is_outside(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app-evil").mkdir()
    assert not Scope(tmp_path / "app").contains(tmp_path / "app-evil" / "x.py")


def test_relative(root: Path, tmp_path: Path) -> None:
    scope = Scope(root)
    assert scope.relative(root / "pkg" / "a.py") == "pkg/a.py"
    assert scope.relative("pkg/a.py") == "pkg/a.py"
    with pytest.raises(ScopeError):
        scope.relative(tmp_path / "secret.txt")


def test_read_text(root: Path) -> None:
    (root / "u.py").write_bytes(b"ok \xff\n")
    scope = Scope(root)
    assert scope.read_text("pkg/a.py") == "print('a')\n"
    assert scope.read_text("u.py") == "ok \ufffd\n"


def test_read_text_refuses(root: Path, tmp_path: Path) -> None:
    scope = Scope(root)
    (root / "big.py").write_text("x" * 101)
    with pytest.raises(ScopeError):
        scope.read_text("big.py", max_bytes=100)
    assert scope.read_text("big.py", max_bytes=101) == "x" * 101
    with pytest.raises(ScopeError):
        scope.read_text("pkg")
    with pytest.raises(ScopeError):
        scope.read_text("missing.py")
    with pytest.raises(ScopeError):
        scope.read_text("../secret.txt")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_read_text_refuses_fifo(root: Path) -> None:
    os.mkfifo(root / "pipe.py")
    with pytest.raises(ScopeError):
        Scope(root).read_text("pipe.py")
