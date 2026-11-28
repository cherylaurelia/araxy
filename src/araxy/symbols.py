"""Looking up where a function or type is defined, so an agent can follow a call out of its unit. STUB."""
from __future__ import annotations

from collections.abc import Iterable

from .types import Snippet, SourceFile


class SymbolIndex:
    """A regex-built index of definitions across the files of a scan. No third-party parser.

    Index, per language, definitions of functions, methods, classes, structs, enums, traits,
    interfaces, type aliases and C macros (`#define NAME(`). Calls and uses are not definitions.
    """

    def __init__(self, files: Iterable[SourceFile]):
        raise NotImplementedError

    def lookup(self, name: str, *, limit: int = 3, context_lines: int = 60, prefer_file: str = "") -> list[Snippet]:
        """Definitions of `name`, best first, at most `limit`.

        `name` may be qualified ("pkg.Func", "Class::method", "obj->fn", "self.helper"): match on
        the last identifier. Each Snippet starts at the definition line and runs to the end of
        the definition (balanced braces, or the indented block for Python), capped at
        context_lines. Prefer definitions in `prefer_file`, then in the same directory. Unknown
        names and names that are not identifiers return [].
        """
        raise NotImplementedError

    def __len__(self) -> int:
        """How many definitions are indexed."""
        raise NotImplementedError
