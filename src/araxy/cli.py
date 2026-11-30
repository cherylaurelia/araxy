"""The `araxy` command."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, fields, is_dataclass, replace
from pathlib import Path
from typing import Any, NoReturn

from . import __version__, agent_review
from .bench import BenchResult, Case, load_cases, render_bench, run_bench
from .budget import Budget
from .dedupe import dedupe, rank, same_flaw
from .chunker import chunk_file
from .diff import ChangedLines, git_diff, mark_introduced, parse_unified_diff, units_touching
from .gitrun import run_git
from .graph import GraphSwarm, to_mermaid
from .llm import ChatModel, LLMError
from .llm_cache import CachedModel
from .llm_claude_code import EFFORTS, ClaudeCodeModel
from .llm_openai import OpenAICompatModel
from .report_md import render_markdown
from .repo import detect_language, iter_source_files
from .sarif import to_json, to_sarif
from .scope import Scope, ScopeError
from .review import ReviewSwarm
from .swarm import Swarm
from .symbols import SymbolIndex
from .types import SEVERITIES, Finding, ScanResult, SourceFile, Unit

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

_FAIL_ON = ("critical", "high", "medium", "low", "never")
_GIT_TIMEOUT = 60
_KEY_ENV = "ARAXY_API_KEY"


class _UsageError(Exception):
    """A bad command line or configuration: exit code 2."""


class _Parser(argparse.ArgumentParser):
    """An ArgumentParser that raises instead of exiting, so `main` always returns a code."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(f"{self.prog}: {message}")


@dataclass
class _Plan:
    """What a review would look at: the files, and the units that would go to the swarm."""

    files: dict[str, str]
    units: list[Unit]
    total_units: int
    sources: list[SourceFile] = field(default_factory=list)
    changed: ChangedLines | None = None
    errors: list[str] = field(default_factory=list)
    added: ChangedLines = field(default_factory=dict)
    removed: dict[str, list[tuple[int, str]]] = field(default_factory=dict)

    @property
    def reviewed_files(self) -> list[str]:
        """The files that have a unit to review; `files` also holds the rest, as context for the steps."""
        return sorted({unit.file for unit in self.units})


def _int_at_least(minimum: int) -> Callable[[str], int]:
    """An argparse type: an integer >= minimum."""

    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"expected an integer, got {text!r}") from None
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}, got {value}")
        return value

    return parse


def _fraction(text: str) -> float:
    """An argparse type: a number from 0 to 1."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number, got {text!r}") from None
    if not 0.0 <= value <= 1.0:
        raise argparse.ArgumentTypeError(f"must be between 0 and 1, got {text}")
    return value


def _build_parser() -> _Parser:
    common = _Parser(add_help=False, allow_abbrev=False)
    common.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    common.add_argument("--output", metavar="FILE", help="write the report here instead of stdout")
    common.add_argument("--include", action="append", default=[], metavar="GLOB")
    common.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    common.add_argument("--max-calls", type=_int_at_least(0), metavar="N")
    common.add_argument("--max-tokens", type=_int_at_least(0), metavar="N")
    common.add_argument("--concurrency", type=_int_at_least(1), default=8, metavar="N")
    common.add_argument("--min-confidence", type=_fraction, default=0.6, metavar="F")
    common.add_argument("--fail-on", choices=_FAIL_ON, default="high")
    common.add_argument("--model", help="model name; overrides ARAXY_MODEL")
    common.add_argument("--judge-model", help="model for the sceptic step only; overrides ARAXY_JUDGE_MODEL")
    common.add_argument(
        "--review", choices=("security", "bugs", "all"), default="security",
        help="what to look for: security flaws (default), defects a change introduces (pr only), or both",
    )
    common.add_argument(
        "--engine", choices=("line", "graph", "agents"), default="line",
        help="security engine: the line of specialists (default), or the claim graph that chains facts across files; "
        "agents (pr only): instead of any other review, Claude Code agents hunt for defects in a sealed snapshot of the change",
    )
    common.add_argument(
        "--graph", metavar="FILE",
        help="with --engine graph: write the claim graph as JSON, or as a Mermaid drawing of the confirmed chains when FILE ends in .mmd",
    )
    common.add_argument(
        "--max-comments", type=_int_at_least(1), default=5, metavar="N",
        help="pr with --review bugs or all: report at most N defects, the most severe and certain first (default 5)",
    )
    common.add_argument("--about", metavar="TEXT", default="", help="pr: the pull request's title, for the bug reviewers")
    common.add_argument(
        "--spotters", type=_int_at_least(1), default=1, metavar="N",
        help="pr with --review bugs or all: spotter passes per unit, the first broad and the rest each on one family of defects (1 to 4, default 1)",
    )
    common.add_argument(
        "--strong", action="store_true",
        help="pr with --review bugs or all: settings for a capable model: whole changed files, the rest of the "
        "pull request, callers and callees as context, up to 10 suspicions per file",
    )
    common.add_argument(
        "--spotter-context", action="store_true",
        help="pr with --review bugs or all: show the spotter the definitions of functions the changed lines call",
    )
    common.add_argument("--base-url", help="server URL; overrides ARAXY_BASE_URL")
    common.add_argument("--dry-run", action="store_true", help="list what would be reviewed; no model calls")
    common.add_argument("--trace", metavar="FILE", help="write what every step said, one JSON object per line")
    common.add_argument(
        "--cache", metavar="DIR",
        help="keep every model reply in DIR and reuse it when the same call comes again (or ARAXY_CACHE_DIR)",
    )
    common.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")

    parser = _Parser(
        prog="araxy",
        description="Review source code for vulnerabilities with a swarm of small-model agents. "
        "The API key is read only from ARAXY_API_KEY.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"araxy {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="{scan,pr,bench}")
    scan = commands.add_parser("scan", parents=[common], allow_abbrev=False, help="review every source file")
    scan.add_argument("path", nargs="?", default=".")
    pr = commands.add_parser("pr", parents=[common], allow_abbrev=False, help="review only what a change touched")
    pr.add_argument("path", nargs="?", default=".")
    pr.add_argument("--base", required=True, metavar="REF")
    pr.add_argument("--head", default="HEAD", metavar="REF")
    pr.add_argument(
        "--lenses", metavar="NAMES", default=",".join(agent_review.DEFAULT_LENSES),
        help=f"with --engine agents: the hunting agents, comma-separated, from {', '.join(agent_review.LENSES)} "
        "(default: all but gaps)",
    )
    pr.add_argument(
        "--threshold", type=_fraction, default=0.3, metavar="F",
        help="with --engine agents: post the defects whose calibrated probability is at least F (default 0.3)",
    )
    pr.add_argument("--weights", metavar="FILE", help="with --engine agents: the posting model (default: the one araxy ships)")
    bench = commands.add_parser("bench", parents=[common], allow_abbrev=False, help="run the CVE review benchmark")
    bench.add_argument("cases", metavar="CASES.json")
    return parser


def _parse(argv: Sequence[str]) -> argparse.Namespace:
    """Parse the command line. Unknown options are reported by name only, never with their values."""
    args, extras = _build_parser().parse_known_args(list(argv))
    if extras:
        names = sorted({e.split("=", 1)[0] for e in extras if e.startswith("-")})
        shown = ", ".join(names) if names else f"{len(extras)} extra argument(s)"
        hint = ""
        if any("key" in n.lower() or "token" in n.lower() for n in names):
            hint = f" (the API key is read only from the {_KEY_ENV} environment variable)"
        raise _UsageError(f"araxy: unrecognized arguments: {shown}{hint}")
    return args


class _Console:
    """Writes progress and errors to stderr: control characters removed and the API key redacted."""

    def __init__(self, quiet: bool, secret: str):
        self._quiet = quiet
        self._secret = secret
        self._lock = threading.Lock()

    def redact(self, text: str) -> str:
        """The text with the API key, if any, replaced."""
        return text.replace(self._secret, "[redacted]") if self._secret else text

    def clean(self, text: object) -> str:
        """One printable line: control characters become "?" and the key is redacted."""
        return self.redact("".join(ch if ch.isprintable() else "?" for ch in str(text)))

    def error(self, text: object) -> None:
        with self._lock:
            sys.stderr.write(self.clean(text) + "\n")

    def progress(self, text: object) -> None:
        if not self._quiet:
            self.error(text)


_STEP_RECORDS = frozenset({"entries", "flows", "hypothesis", "verdict", "suspects", "check", "facts", "chain"})


def _plain(value: Any) -> Any:
    """A step record as JSON-ready data: dataclasses become dicts, tuples become lists."""
    if is_dataclass(value) and not isinstance(value, type):
        return _plain(asdict(value))
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


class _Events:
    """Passes every event to the progress printer and, when tracing, keeps the step records."""

    def __init__(self, progress: Callable[[str, dict[str, Any]], None], trace: list[str] | None):
        self._progress = progress
        self._trace = trace
        self._lock = threading.Lock()

    def __call__(self, kind: str, data: dict[str, Any]) -> None:
        if self._trace is not None and kind in _STEP_RECORDS:
            line = json.dumps({"kind": kind, **_plain(data)}, ensure_ascii=False)
            with self._lock:
                self._trace.append(line)
        self._progress(kind, data)


class _Progress:
    """The swarm's event handler: one stderr line per finished unit, finding or error."""

    def __init__(self, console: _Console, total: int):
        self._console = console
        self._total = total
        self._done = 0
        self._lock = threading.Lock()

    def __call__(self, kind: str, data: dict[str, Any]) -> None:
        if kind == "unit_done":
            with self._lock:
                self._done += 1
                done = self._done
            unit = data.get("unit_id", data.get("unit", ""))
            self._console.progress(f"[{done}/{self._total}] reviewed {getattr(unit, 'id', unit)}")
        elif kind == "finding":
            finding = data.get("finding")
            title = getattr(finding, "title", data.get("title", ""))
            self._console.progress(f"finding: {title}")
        elif kind == "error":
            self._console.progress(f"error: {data.get('message', data.get('error', ''))}")


def _git(root: Path, *args: str) -> str:
    """Run one read-only git command in root and return its trimmed stdout; RuntimeError on failure."""
    try:
        proc = run_git(root, list(args), timeout=_GIT_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"git {args[0]} timed out after {_GIT_TIMEOUT}s") from exc
    except OSError as exc:
        raise RuntimeError(f"could not run git: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return proc.stdout.decode("utf-8", "replace").strip()


def _changed_lines(
    root: Path, base: str, head: str, detail: tuple[ChangedLines, dict[str, list[tuple[int, str]]]] | None = None
) -> ChangedLines:
    """The lines base...head touched, keyed by path relative to root: the lines it added, and
    the lines on either side of ones it removed without a replacement.

    `detail`, when given, is a pair of dicts filled with the lines the change added or edited
    (without the neighbours of deletions) and with the text of the lines it deleted.
    The files are read from the working tree, so it must have `head` checked out.
    """
    diff = git_diff(root, base, head)
    if _git(root, "rev-parse", "--verify", f"{head}^{{commit}}") != _git(
        root, "rev-parse", "--verify", "HEAD^{commit}"
    ):
        raise RuntimeError(f"the working tree is not at {head!r}; check it out first, araxy reads files from disk")
    prefix = _git(root, "rev-parse", "--show-prefix")
    touched = parse_unified_diff(diff, around_deletions=True)
    if detail is not None:
        gone: dict[str, list[tuple[int, str]]] = {}
        added = parse_unified_diff(diff, removed=gone)
        detail[0].update({path[len(prefix):]: ranges for path, ranges in added.items() if path.startswith(prefix)})
        detail[1].update({path[len(prefix):]: rows for path, rows in gone.items() if path.startswith(prefix)})
    return {path[len(prefix):]: ranges for path, ranges in touched.items() if path.startswith(prefix)}


def _as_committed(root: Path, head: str, sources: list[SourceFile], changed: set[str]) -> list[SourceFile]:
    """The changed files with the text git diffed, not the text on disk.

    Changed line numbers come from the committed blobs, while files are read from the working
    tree, and the two can differ: a committed `.gitattributes` working-tree-encoding rewrites
    a file at checkout, and on a case-insensitive file system two paths that differ only in
    case share one file on disk. The author of the change controls both, so the review reads
    each changed file's blob at `head` (raw, no filters) when it differs from the disk copy.
    """
    prefix = _git(root, "rev-parse", "--show-prefix")
    out: list[SourceFile] = []
    for source in sources:
        if source.path in changed:
            try:
                proc = run_git(root, ["cat-file", "blob", f"{head}:{prefix}{source.path}"], timeout=_GIT_TIMEOUT)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"could not read {source.path} at {head}: {exc}") from exc
            if proc.returncode == 0:
                text = proc.stdout.decode("utf-8", "replace")
                if text != source.text:
                    source = SourceFile(path=source.path, language=source.language, text=text)
        out.append(source)
    return out


def _plan(path: str | Path, args: argparse.Namespace, base: str | None, head: str) -> _Plan:
    """Collect the files and units to review; in PR mode keep only the units the change touched."""
    scope = Scope(path)
    added: ChangedLines = {}
    removed: dict[str, list[tuple[int, str]]] = {}
    touched = _changed_lines(scope.root, base, head, (added, removed)) if base is not None else None
    skipped: dict[str, str] = {}
    bugs = getattr(args, "review", "security") in ("bugs", "all")
    sources = list(
        iter_source_files(
            scope.root, include=args.include, exclude=args.exclude, force=set(touched or ()), skipped=skipped,
            also=set(touched or ()) if bugs else (),
        )
    )
    if touched is not None:
        sources = _as_committed(scope.root, head, sources, set(touched))
    units = [unit for source in sources for unit in chunk_file(source)]
    total = len(units)
    errors: list[str] = []
    if touched is not None:
        units = units_touching(units, touched)
        errors = [
            f"changed but not reviewed: {changed_path} ({skipped[changed_path]})"
            for changed_path in sorted(touched)
            if changed_path in skipped and detect_language(changed_path) is not None
        ]
    return _Plan(
        files={s.path: s.text for s in sources},
        units=units,
        total_units=total,
        sources=sources,
        changed=touched,
        errors=errors,
        added=added,
        removed=removed,
    )


def _review(
    plan: _Plan,
    args: argparse.Namespace,
    model: ChatModel,
    budget: Budget,
    console: _Console,
    judge: ChatModel | None = None,
    trace: list[str] | None = None,
    graph: dict[str, Any] | None = None,
) -> ScanResult:
    """Run the swarm over a plan, and in PR mode mark which findings the change introduced.

    `graph`, when given, is filled with the claim graph the graph engine built.

    `judge`, when given, is the model for the sceptic step: the one step that decides whether a
    lead is reported, and so the one worth a stronger model than the rest.
    """
    mode = getattr(args, "review", "security")
    symbols = SymbolIndex(plan.sources)
    code_units = [unit for unit in plan.units if unit.language != "text"]
    result = ScanResult()
    if mode in ("security", "all") and getattr(args, "engine", "line") == "graph":
        engine = GraphSwarm(
            model,
            judge=judge,
            files=plan.files,
            budget=budget,
            concurrency=args.concurrency,
            min_confidence=args.min_confidence,
            on_event=_Events(_Progress(console, len(code_units)), trace),
        )
        outcome = engine.scan(code_units)
        result = outcome.result
        result.findings = [replace(f, id=f"ARX-{n:03d}") for n, f in enumerate(rank(result.findings), 1)]
        if graph is not None:
            graph.update(outcome.graph)
    elif mode in ("security", "all"):
        swarm = Swarm(
            model,
            models={"skeptic": judge} if judge is not None else None,
            files=plan.files,
            symbols=symbols,
            budget=budget,
            concurrency=args.concurrency,
            min_confidence=args.min_confidence,
            on_event=_Events(_Progress(console, len(code_units)), trace),
        )
        result = swarm.scan(code_units)
    if mode in ("bugs", "all"):
        reviewers = ReviewSwarm(
            model,
            judge=judge,
            files=plan.files,
            added=plan.added,
            removed=plan.removed,
            symbols=symbols,
            budget=budget,
            concurrency=args.concurrency,
            min_confidence=args.min_confidence,
            about=getattr(args, "about", ""),
            max_findings=getattr(args, "max_comments", None),
            spotters=min(getattr(args, "spotters", 1), 4),
            spotter_context=getattr(args, "spotter_context", False),
            strong=getattr(args, "strong", False),
            on_event=_Events(_Progress(console, len(plan.units)), trace),
        )
        result = _merge_results(result, reviewers.scan(plan.units), both=mode == "all",
                                apart=getattr(args, "engine", "line") == "graph")
    if plan.changed is not None:
        mark_introduced(result.findings, plan.changed)
    result.errors = [*plan.errors, *result.errors]
    return result


def _merge_apart(security: Sequence[Finding], bugs: Sequence[Finding]) -> list[Finding]:
    """`security` findings stay apart (two routes into one dangerous line are two findings); each
    bug-review finding is merged into the first one it repeats. Ranked and numbered."""
    out = list(security)
    for bug in dedupe(bugs):
        for i, finding in enumerate(out):
            if same_flaw(finding, bug):
                out[i] = dedupe([finding, bug])[0]
                break
        else:
            out.append(bug)
    return [replace(f, id=f"ARX-{n:03d}") for n, f in enumerate(rank(out), 1)]


def _merge_results(security: ScanResult, bugs: ScanResult, *, both: bool, apart: bool = False) -> ScanResult:
    """The security line's result with the bug review's added: findings ranked together, the call
    and token counts summed, and the bug review's own counters under "review_" names. With `apart`
    the security findings are never merged with each other (see _merge_apart)."""
    stats = dict(security.stats) if both else {}
    for name in ("llm_calls", "prompt_tokens", "completion_tokens", "errors"):
        stats[name] = stats.get(name, 0) + bugs.stats.get(name, 0)
    stats["seconds"] = round(stats.get("seconds", 0) + bugs.stats.get("seconds", 0), 3)
    if not both:
        stats["units"], stats["units_total"] = bugs.stats.get("units", 0), bugs.stats.get("units_total", 0)
    for name in ("units", "suspects", "confirmed", "refuted", "uncertain", "dropped_evidence", "dropped_by_limit"):
        stats[f"review_{name}"] = bugs.stats.get(name, 0)
    return ScanResult(
        findings=_merge_apart(security.findings, bugs.findings) if apart else dedupe([*security.findings, *bugs.findings]),
        stats=stats,
        errors=[*security.errors, *bugs.errors],
        budget_exhausted=security.budget_exhausted or bugs.budget_exhausted,
    )


def _load_model(args: argparse.Namespace, env: Mapping[str, str]) -> ChatModel:
    """The model from ARAXY_* variables, with --model / --base-url taking precedence."""
    merged = dict(env)
    if args.model is not None:
        merged["ARAXY_MODEL"] = args.model
    if args.base_url is not None:
        merged["ARAXY_BASE_URL"] = args.base_url
    return _from_env(merged)


def _from_env(env: Mapping[str, str]) -> ChatModel:
    """A ClaudeCodeModel when ARAXY_BASE_URL is `claude-code:`, else an OpenAICompatModel."""
    try:
        if env.get("ARAXY_BASE_URL", "").strip().rstrip(":/") == "claude-code":
            return ClaudeCodeModel.from_env(env)
        return OpenAICompatModel.from_env(env)
    except LLMError as exc:
        raise _UsageError(f"araxy: {exc}") from None


def _load_judge(args: argparse.Namespace, env: Mapping[str, str]) -> ChatModel | None:
    """The judging step's own model (--judge-model, else ARAXY_JUDGE_MODEL), or None.

    ARAXY_JUDGE_EXTRA_BODY, ARAXY_JUDGE_OUTPUT_HEADROOM, ARAXY_JUDGE_BASE_URL,
    ARAXY_JUDGE_API_KEY and ARAXY_JUDGE_CLAUDE_EFFORT, when set, replace their ARAXY_* counterparts
    for the judge only, so the judge can think while the other steps answer directly, or run on
    another server. Any of them alone is enough to get a judge.
    """
    name = args.judge_model if args.judge_model is not None else env.get("ARAXY_JUDGE_MODEL", "")
    own = [key for key in ("ARAXY_JUDGE_EXTRA_BODY", "ARAXY_JUDGE_OUTPUT_HEADROOM", "ARAXY_JUDGE_BASE_URL",
                           "ARAXY_JUDGE_API_KEY", "ARAXY_JUDGE_CLAUDE_EFFORT") if key in env]
    if not name.strip() and not own:
        return None
    merged = dict(env)
    if args.model is not None:
        merged["ARAXY_MODEL"] = args.model
    if name.strip():
        merged["ARAXY_MODEL"] = name.strip()
    if args.base_url is not None:
        merged["ARAXY_BASE_URL"] = args.base_url
    for key in own:
        merged[key.replace("_JUDGE", "")] = env[key]
    return _from_env(merged)


def _cached(
    args: argparse.Namespace, env: Mapping[str, str], model: ChatModel, judge: ChatModel | None
) -> tuple[ChatModel, ChatModel | None, list[CachedModel]]:
    """`model` and `judge` behind a reply cache in --cache DIR (else ARAXY_CACHE_DIR), when one is set.

    DIR is created if missing and refused, before any model call, when it cannot be created or
    written. Each model's cache salt is its own settings, so the two never share a reply unless
    they would send the same request.
    """
    directory = args.cache if args.cache is not None else env.get("ARAXY_CACHE_DIR", "")
    if not directory.strip():
        return model, judge, []
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        raise _UsageError(f"--cache {directory}: cannot create it: {exc.strerror or exc}") from None
    if not (os.path.isdir(directory) and os.access(directory, os.W_OK | os.X_OK)):
        raise _UsageError(f"--cache {directory}: not a writable directory")

    def wrap(inner: ChatModel) -> CachedModel:
        settings = inner.settings if isinstance(inner, (OpenAICompatModel, ClaudeCodeModel)) else {"model": inner.name}
        return CachedModel(inner, directory, json.dumps(settings, sort_keys=True))

    cached_model = wrap(model)
    cached_judge = wrap(judge) if judge is not None else None
    return cached_model, cached_judge, [c for c in (cached_model, cached_judge) if c is not None]


def _call_bound(units: int, max_calls: int | None) -> str:
    """The dry-run line about model calls."""
    if max_calls is not None:
        return f"model calls: at most {max_calls} (--max-calls); at least {min(units, max_calls)}"
    return f"model calls: at least {units} (one per unit); no upper bound without --max-calls"


def _plan_text(plan: _Plan, label: str, max_calls: int | None, console: _Console) -> str:
    by_file: dict[str, list[Unit]] = {}
    for unit in plan.units:
        by_file.setdefault(unit.file, []).append(unit)
    lines = [console.clean(label)]
    if plan.changed is not None:
        lines.append(f"{len(plan.units)} of {plan.total_units} units touch the change")
    lines.append(f"{len(plan.reviewed_files)} files, {len(plan.units)} units to review")
    lines.extend(console.clean(error) for error in plan.errors)
    for path in sorted(by_file):
        lines.append(f"  {console.clean(path)}")
        for unit in by_file[path]:
            name = f" {console.clean(unit.name)}" if unit.name else ""
            lines.append(f"    {unit.start_line}-{unit.end_line}{name}")
    lines.append(_call_bound(len(plan.units), max_calls))
    return "\n".join(lines) + "\n"


def _plan_dict(plan: _Plan, label: str, max_calls: int | None) -> dict[str, Any]:
    return {
        "target": label,
        "files": plan.reviewed_files,
        "units": [{"id": u.id, "file": u.file, "start_line": u.start_line, "end_line": u.end_line, "name": u.name}
                  for u in plan.units],
        "total_units": plan.total_units,
        "errors": list(plan.errors),
        "min_model_calls": len(plan.units) if max_calls is None else min(len(plan.units), max_calls),
        "max_model_calls": max_calls,
    }


def _exit_code(result: ScanResult, fail_on: str, pr_mode: bool) -> int:
    """1 for a finding at or above fail_on (in PR mode only ones the change introduced), else 3 or 0."""
    if fail_on != "never":
        limit = SEVERITIES.index(fail_on)
        info = SEVERITIES.index("info")
        for finding in result.findings:
            if pr_mode and finding.introduced_by_change is not True:
                continue
            rank = SEVERITIES.index(finding.severity) if finding.severity in SEVERITIES else info
            if rank <= limit:
                return EXIT_FINDINGS
    if result.errors or result.budget_exhausted:
        return EXIT_INCOMPLETE
    return EXIT_CLEAN


def _redact_result(result: ScanResult, console: _Console) -> None:
    """Remove the API key from every string a report could show, in place, before rendering escapes it."""
    result.errors = [console.redact(error) for error in result.errors]
    for finding in result.findings:
        for item in fields(finding):
            value = getattr(finding, item.name)
            if isinstance(value, str):
                setattr(finding, item.name, console.redact(value))
        finding.trace = [console.redact(step) for step in finding.trace]
        finding.evidence = [replace(e, file=console.redact(e.file), quote=console.redact(e.quote)) for e in finding.evidence]


def _render(result: ScanResult, fmt: str, target: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "sarif":
        return json.dumps(to_sarif(result, tool_version=__version__), indent=2) + "\n"
    return render_markdown(result, target=target)


def _check_output_path(option: str, path: str | None, reviewed: str | Path) -> None:
    """Refuse an output path whose directory runs through a symbolic link inside the reviewed tree.

    The author of a change can commit a directory symlink, so a report written to
    `reports/araxy.sarif` inside the checkout could land in any directory the runner can write.
    """
    if not path:
        return
    root = Path(os.path.abspath(reviewed))
    parent = Path(os.path.abspath(path)).parent
    try:
        below = parent.relative_to(root)
    except ValueError:
        return
    current = root
    for part in below.parts:
        current = current / part
        if current.is_symlink():
            raise _UsageError(f"{option} {path}: {current} is a symbolic link inside the reviewed tree; write the report elsewhere")


def _check_output_dir(option: str, path: str | None) -> None:
    """Refuse an output path whose directory is missing or not writable, before any model call is spent."""
    if not path:
        return
    parent = Path(path).parent
    if not (parent.is_dir() and os.access(parent, os.W_OK | os.X_OK)):
        raise _UsageError(f"{option} {path}: {parent} is not a writable directory")


def _write_file(path: str, data: bytes) -> None:
    """Write `data` to `path` without following a symlink there and without leaving half a file.

    The report often lands inside the checkout under review, where the author of the change may
    have committed a symlink under the report's name. The data goes to a new temporary file in
    the same directory, which then replaces whatever is at `path` (a symlink is replaced, not
    followed).
    """
    target = Path(path)
    handle, temporary = tempfile.mkstemp(prefix=".araxy-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        mask = os.umask(0)
        os.umask(mask)
        os.chmod(temporary, 0o666 & ~mask)
        os.replace(temporary, target)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _emit(text: str, output: str | None, console: _Console) -> None:
    """Write the report to --output or stdout, with the API key redacted.

    The text is fully rendered and encoded before anything is opened, and characters the
    destination cannot encode (a lone surrogate from model output, for one) are replaced, so a
    bad character can neither abort the report nor truncate the file.
    """
    text = console.redact(text)
    if output is None:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        sys.stdout.write(text.encode(encoding, "replace").decode(encoding, "replace"))
        sys.stdout.flush()
    else:
        _write_file(output, text.encode("utf-8", "replace"))


def _run_scan(args: argparse.Namespace, model: ChatModel | None, console: _Console) -> int:
    pr_mode = args.command == "pr"
    base = args.base if pr_mode else None
    head = args.head if pr_mode else "HEAD"
    target = f"{args.path} ({base}...{head})" if pr_mode else str(args.path)
    if args.engine == "agents":
        if not pr_mode:
            raise _UsageError("araxy scan: --engine agents reviews a change; use it with `araxy pr --base REF`")
        return _run_agents(args, console, target)
    if args.review != "security" and not pr_mode:
        raise _UsageError("araxy scan: --review bugs looks at what a change introduces; use it with `araxy pr --base REF`")
    if args.graph and args.engine != "graph":
        raise _UsageError(f"araxy {args.command}: --graph needs --engine graph")
    judge: ChatModel | None = None
    if model is None and not args.dry_run:
        model = _load_model(args, os.environ)
        judge = _load_judge(args, os.environ)
    for option, value in (("--output", args.output), ("--trace", args.trace), ("--graph", getattr(args, "graph", None))):
        _check_output_dir(option, value)
        _check_output_path(option, value, args.path)
    caches: list[CachedModel] = []
    if model is not None and not args.dry_run:
        model, judge, caches = _cached(args, os.environ, model, judge)
    plan = _plan(args.path, args, base, head)
    if args.dry_run:
        if args.format == "json":
            text = json.dumps(_plan_dict(plan, target, args.max_calls), indent=2) + "\n"
        else:
            text = _plan_text(plan, target, args.max_calls, console)
        _emit(text, args.output, console)
        return EXIT_INCOMPLETE if plan.errors else EXIT_CLEAN
    assert model is not None
    console.progress(f"araxy: reviewing {len(plan.units)} units in {len(plan.reviewed_files)} files with {model.name}")
    trace: list[str] | None = [] if args.trace else None
    graph: dict[str, Any] | None = {} if getattr(args, "graph", None) else None
    result = _review(plan, args, model, Budget(args.max_calls, args.max_tokens), console, judge, trace, graph)
    if caches:
        result.stats["cache_hits"] = sum(c.hits for c in caches)
        result.stats["cache_misses"] = sum(c.misses for c in caches)
    _redact_result(result, console)
    if graph is not None:
        text = to_mermaid(graph) if args.graph.lower().endswith(".mmd") else json.dumps(graph, ensure_ascii=False, indent=1) + "\n"
        _write_file(args.graph, console.redact(text).encode("utf-8", "replace"))
    if trace is not None:
        _write_file(args.trace, "".join(console.redact(line) + "\n" for line in trace).encode("utf-8", "replace"))
    for error in result.errors:
        console.error(f"araxy: error: {error}")
    if result.budget_exhausted:
        console.error("araxy: the budget ran out; the scan stopped early")
    _emit(_render(result, args.format, target), args.output, console)
    return _exit_code(result, args.fail_on, pr_mode)


def _agent_settings(args: argparse.Namespace, env: Mapping[str, str]) -> agent_review.Settings:
    """The agents engine's settings from the options; with ARAXY_BASE_URL (or --base-url) `claude-code:`,
    ARAXY_MODEL / ARAXY_CLAUDE_EFFORT set the main seat and ARAXY_JUDGE_MODEL / ARAXY_JUDGE_CLAUDE_EFFORT
    the second (the mythos lens and the second ranker). --model and --judge-model always do."""
    base_url = args.base_url if args.base_url is not None else env.get("ARAXY_BASE_URL", "")
    claude = base_url.strip().rstrip(":/") == "claude-code"
    seats = dict(agent_review.SEATS)
    for seat, chosen, model_var, effort_var in (("primary", args.model, "ARAXY_MODEL", "ARAXY_CLAUDE_EFFORT"),
                                                ("second", args.judge_model, "ARAXY_JUDGE_MODEL", "ARAXY_JUDGE_CLAUDE_EFFORT")):
        model = (chosen or (env.get(model_var, "") if claude else "")).strip() or seats[seat].model
        effort = (env.get(effort_var, "") if claude else "").strip() or seats[seat].effort
        if effort not in EFFORTS:
            raise _UsageError(f"araxy: {effort_var} must be one of {', '.join(EFFORTS)}")
        seats[seat] = agent_review.Seat(model, effort)
    lenses = tuple(name.strip() for name in args.lenses.split(",") if name.strip())
    unknown = [name for name in lenses if name not in agent_review.LENSES]
    if unknown or not lenses:
        raise _UsageError(f"araxy pr: --lenses: unknown {', '.join(unknown) or 'empty list'}; "
                          f"choose from {', '.join(agent_review.LENSES)}")
    try:
        weights = agent_review.Weights.load(args.weights)
    except ValueError as exc:
        raise _UsageError(f"araxy pr: --weights: {exc}") from None
    return agent_review.Settings(lenses=lenses, seats=seats, weights=weights, threshold=args.threshold,
                                 concurrency=args.concurrency)


def _run_agents(args: argparse.Namespace, console: _Console, target: str) -> int:
    """`araxy pr --engine agents`: the agent review of base...head, reported like any other review."""
    for option in ("dry_run", "max_calls", "max_tokens"):
        if getattr(args, option) not in (None, False):
            raise _UsageError(f"araxy pr: --engine agents has no --{option.replace('_', '-')}; "
                              "a review makes about 15 model calls")
    settings = _agent_settings(args, os.environ)
    _check_output_dir("--output", args.output)
    _check_output_path("--output", args.output, args.path)
    console.progress(f"araxy: reviewing {target} with {len(settings.lenses)} agents")
    result = agent_review.review(Path(args.path), args.base, args.head, about=args.about, settings=settings,
                                 progress=console.progress)
    _redact_result(result, console)
    for error in result.errors:
        console.error(f"araxy: error: {error}")
    _emit(_render(result, args.format, target), args.output, console)
    return _exit_code(result, args.fail_on, True)


def _bench_dict(result: BenchResult) -> dict[str, Any]:
    return {
        "araxy_version": __version__,
        "cases": [{**asdict(score), "solved": score.solved} for score in result.scores],
        "totals": result.totals(),
    }


def _run_bench(args: argparse.Namespace, model: ChatModel | None, console: _Console) -> int:
    if args.format == "sarif":
        raise _UsageError("araxy bench: --format sarif is not available for bench; use markdown or json")
    if args.engine == "agents":
        raise _UsageError("araxy bench: --engine agents runs only with `araxy pr`")
    try:
        cases = load_cases(args.cases)
    except (ValueError, OSError) as exc:
        raise _UsageError(f"araxy bench: cannot load {args.cases}: {exc}") from None
    _check_output_dir("--output", args.output)
    if args.dry_run:
        plans = [(case, _plan(case.repo, args, case.base, case.head)) for case in cases]
        if args.format == "json":
            payload = {"cases": [_plan_dict(p, c.id, args.max_calls) for c, p in plans]}
            text = json.dumps(payload, indent=2) + "\n"
        else:
            text = "".join(_plan_text(p, f"{c.id}: {c.base}...{c.head}", args.max_calls, console) for c, p in plans)
        _emit(text, args.output, console)
        return EXIT_CLEAN
    judge: ChatModel | None = None
    if model is None:
        model = _load_model(args, os.environ)
        judge = _load_judge(args, os.environ)
    model, judge, _ = _cached(args, os.environ, model, judge)
    budget = Budget(args.max_calls, args.max_tokens)
    incomplete = False

    def scan(case: Case) -> Sequence[Finding]:
        nonlocal incomplete
        console.progress(f"araxy: case {case.id}")
        result = _review(_plan(case.repo, args, case.base, case.head), args, model, budget, console, judge)
        for error in result.errors:
            console.error(f"araxy: {case.id}: error: {error}")
        incomplete = incomplete or bool(result.errors) or result.budget_exhausted
        return result.findings

    bench = run_bench(cases, scan)
    for score in bench.scores:
        if score.error:
            incomplete = True
            console.error(f"araxy: {score.case_id}: {score.error}")
    text = json.dumps(_bench_dict(bench), indent=2) + "\n" if args.format == "json" else render_bench(bench)
    _emit(text, args.output, console)
    return EXIT_INCOMPLETE if incomplete else EXIT_CLEAN


def main(argv: Sequence[str] | None = None, *, model: ChatModel | None = None) -> int:
    """Entry point. Returns the process exit code.

    araxy scan [PATH]            review every source file under PATH (default ".")
    araxy pr [PATH] --base REF [--head REF]
                                 review only the code a change touched (git diff REF...HEAD),
                                 and mark findings the change introduced (it touched a line
                                 between the entry point and the sink); a changed source
                                 file that cannot be reviewed is an error
    araxy pr [PATH] --base REF --engine agents [--lenses NAMES] [--threshold F] [--weights FILE]
                                 instead, Claude Code agents review a sealed snapshot of the
                                 change (araxy.agent_review); --model and --judge-model pick
                                 the models of its two seats
    araxy bench CASES.json       run the CVE review benchmark and print the score table

    Common options:
      --format {markdown,json,sarif}   default markdown
      --output FILE                    default stdout
      --include GLOB / --exclude GLOB  repeatable
      --max-calls N / --max-tokens N   budget limits
      --concurrency N                  default 8
      --min-confidence F               default 0.6
      --fail-on {critical,high,medium,low,never}   default high: exit 1 if a finding at or
                                       above this severity is reported (in `pr`, only findings
                                       whose flow the change touched count)
      --model/--base-url               override ARAXY_MODEL / ARAXY_BASE_URL (the key is only
                                       ever read from ARAXY_API_KEY, never from a flag)
      --judge-model MODEL              a second model, on the same server, for the sceptic step
                                       alone (or ARAXY_JUDGE_MODEL); the other steps keep --model
      --dry-run                        list the files and units that would be reviewed, and
                                       an upper bound on model calls, without calling a model
      --trace FILE                     (scan, pr) write what every step said about every lead,
                                       one JSON object per line, to see where a flaw was lost
      --cache DIR                      keep every model reply in DIR (or ARAXY_CACHE_DIR) and
                                       reuse it on a rerun instead of paying for it again
      -q/--quiet                       no progress on stderr

    Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or configuration error
    (bad path, missing ARAXY_* variable, git failure), 3 the scan ran but hit errors or its
    budget and found nothing to fail on. Progress goes to stderr; only the report goes to
    stdout. `main` takes an optional `model=` keyword-only argument (a ChatModel) used
    instead of the environment, so tests can inject a ScriptedModel.
    """
    console = _Console(quiet=False, secret=os.environ.get(_KEY_ENV, "").strip())
    try:
        args = _parse(sys.argv[1:] if argv is None else argv)
    except _UsageError as exc:
        console.error(exc)
        console.error("usage: araxy {scan,pr,bench} [options]; see araxy --help")
        return EXIT_USAGE
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_CLEAN
    console = _Console(quiet=args.quiet, secret=os.environ.get(_KEY_ENV, "").strip())
    try:
        if args.command == "bench":
            return _run_bench(args, model, console)
        return _run_scan(args, model, console)
    except _UsageError as exc:
        console.error(exc)
        return EXIT_USAGE
    except (ScopeError, ValueError, RuntimeError, OSError) as exc:
        console.error(f"araxy: {exc}")
        return EXIT_USAGE
    except LLMError as exc:
        console.error(f"araxy: model error: {exc}")
        return EXIT_INCOMPLETE


if __name__ == "__main__":
    raise SystemExit(main())
