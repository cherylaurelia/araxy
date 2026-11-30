"""Bug review of a change by Claude Code agents, each sealed in a snapshot of the change.

snapshot of (repo, base, head): the head tree, no .git, plus .araxy-pr/{diff.patch,title.txt,base/}
  -> hunt: one `claude -p` agent per lens, with Read, Grep and Glob confined to the snapshot
  -> merge: one call without tools groups the pooled comments by defect; `support` = lenses that found it
  -> rank: the second seat (Mythos) scores every defect three times; `importance` = the mean of its scores
  -> post: a logistic model of importance and support gives `p`; defects with p >= threshold, by p

Every model call goes through one `Runner`, so tests can stand in for the `claude` command.
"""
from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from .diff import _check_ref
from .gitrun import run_git
from .llm import LLMError
from .types import Finding, ScanResult

ATTEMPTS = 3
RANK_REPEATS = 3
CALL_TIMEOUT = 3600.0
GIT_TIMEOUT = 600.0
HUNT_TOOLS = "Read,Grep,Glob"

# A runner sends one prompt on stdin to `cmd`, run in `cwd` with `env`, and returns its stdout.
Runner = Callable[[Sequence[str], str, str, Mapping[str, str]], str]


@dataclass(frozen=True)
class Seat:
    """A model and the effort it runs at."""

    model: str
    effort: str | None


@dataclass(frozen=True)
class Lens:
    """One hunting agent: a prompt (a file in araxy/lenses), the seat it runs on, and whether its
    prompt needs `{known}`, the defects the other lenses found (it then runs after a first merge)."""

    name: str
    prompt: str
    seat: str
    needs_known: bool = False


LENSES: dict[str, Lens] = {lens.name: lens for lens in (
    Lens("general", "general", "primary"),
    Lens("behaviour", "behaviour", "primary"),
    Lens("contracts", "contracts", "primary"),
    Lens("siblings", "siblings", "primary"),
    Lens("intent", "intent", "primary"),
    Lens("security", "security", "primary"),
    Lens("details", "details", "primary"),
    Lens("mythos", "general", "second"),
    Lens("gaps", "gaps", "primary", needs_known=True),
)}
DEFAULT_LENSES = ("general", "behaviour", "contracts", "siblings", "intent", "security", "details", "mythos")
SEATS: dict[str, Seat] = {"primary": Seat("claude-opus-5-5", "high"), "second": Seat("claude-mythos-5-2", "medium")}
RANKERS = ("second",)  # Mythos ranks alone: LORO-CV F1 59.9 vs 56.5 for the mean of both (decision.tsv p2-ranker)

HUNT_SCHEMA = {"type": "object", "required": ["findings"], "properties": {"findings": {"type": "array", "items": {
    "type": "object", "required": ["file", "line", "title", "description", "severity", "confidence"],
    "properties": {"file": {"type": "string"}, "line": {"type": "integer"}, "title": {"type": "string"},
                   "description": {"type": "string"},
                   "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                   "confidence": {"type": "number"}}}}}}
MERGE_SCHEMA = {"type": "object", "required": ["groups"], "properties": {"groups": {"type": "array", "items": {
    "type": "object", "required": ["members", "best"], "properties": {
        "members": {"type": "array", "items": {"type": "integer"}}, "best": {"type": "integer"}}}}}}
RANK_SCHEMA = {"type": "object", "required": ["scores"], "properties": {"scores": {"type": "array", "items": {
    "type": "object", "required": ["id", "p"], "properties": {"id": {"type": "integer"}, "p": {"type": "number"}}}}}}

MERGE_PROMPT = """Below are {n} review comments that several reviewers left on one pull request, numbered from 0.
Group the comments that describe the same defect: the same root cause, where one fix would resolve all of them, even when they are worded differently or point at different lines. Comments about different defects stay in different groups, even when they sit on the same line or in the same function. When one comment mentions two separate problems, put it with the group of its main problem. Every number from 0 to {last} must appear in exactly one group.
For each group, name as "best" the member that states the defect most completely and concretely: what is wrong, where, and what goes wrong as a result.

{items}"""
RANK_PROMPT = """A pull request titled "{title}" received the review comments below, numbered from 0. Several automated reviewers wrote them, so some are wrong, minor or about code the pull request did not change.

For each comment, estimate the probability (0 to 1) that an experienced reviewer of this codebase, reading the pull request carefully, would flag the same issue as a real defect introduced by this pull request. Real, user-visible failures in the code the pull request changes score high. Speculative, cosmetic, pre-existing, or defensive-coding remarks score low. Judge each comment on its merits; the scores need not sum to anything.
{extra}
{items}"""


@dataclass(frozen=True)
class Weights:
    """The posting model, in the shape fit.py writes: logistic weights for
    [bias, importance, support / npass, 1 / (1 + rank by importance), support / most support in the PR]."""

    weights: tuple[float, ...]
    npass: int

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Weights":
        """Read a model file; the one shipped with araxy when `path` is None. ValueError if it is not one."""
        try:
            text = Path(path).read_text() if path else resources.files(__package__).joinpath("agent_weights.json").read_text()
            data = json.loads(text)
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read the posting model {path or 'agent_weights.json'}: {exc}") from None
        if not isinstance(data, dict):
            raise ValueError("the posting model must be a JSON object")
        weights, npass = data.get("weights"), data.get("npass")
        if data.get("rich"):
            raise ValueError('the posting model must have "rich": false; rich features are not supported')
        if not (isinstance(weights, list) and len(weights) == 5 and all(_number(w) for w in weights)):
            raise ValueError('the posting model needs "weights": a list of 5 numbers')
        if not (isinstance(npass, int) and npass >= 1):
            raise ValueError('the posting model needs "npass": a positive integer')
        return cls(tuple(float(w) for w in weights), npass)


@dataclass(frozen=True)
class Settings:
    """What a review runs: the lenses by name, the model of each seat, the posting model and threshold."""

    lenses: tuple[str, ...] = DEFAULT_LENSES
    seats: Mapping[str, Seat] = field(default_factory=lambda: dict(SEATS))
    weights: Weights | None = None
    threshold: float = 0.3
    concurrency: int = 8


@dataclass(frozen=True)
class Comment:
    """One finding one lens reported."""

    lens: str
    file: str
    line: int
    title: str
    description: str
    severity: str
    confidence: float

    def text(self) -> str:
        return f"`{self.file}` line {self.line}: {self.title.strip()} {self.description.strip()}"


@dataclass
class Defect:
    """A group of comments about one defect, led by the one that states it best."""

    members: list[Comment]
    importance: float = -1.0
    p: float = 0.0

    @property
    def lead(self) -> Comment:
        return self.members[0]

    @property
    def support(self) -> int:
        return len({m.lens for m in self.members})


def run_process(cmd: Sequence[str], prompt: str, cwd: str, env: Mapping[str, str]) -> str:
    """The real runner: the `claude` command. A run past CALL_TIMEOUT returns no output."""
    try:
        done = subprocess.run(list(cmd), input=prompt, capture_output=True, text=True, cwd=cwd, env=dict(env),
                              timeout=CALL_TIMEOUT)
    except FileNotFoundError:
        raise LLMError(f"the {cmd[0]!r} command was not found") from None
    except subprocess.TimeoutExpired:
        return ""
    return done.stdout or done.stderr


def command(seat: Seat, schema: dict[str, Any], tools: str) -> list[str]:
    """One sealed `claude -p` call: no settings, MCP servers, slash commands or saved session."""
    cmd = ["claude", "-p", "--model", seat.model, "--restricted", "--tools", tools, "--setting-sources", "",
           "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence", "--output-format", "json",
           "--json-schema", json.dumps(schema)]
    if tools:
        cmd += ["--allowedTools", tools]
    if seat.effort:
        cmd += ["--effort", seat.effort]
    return cmd


class _Calls:
    """Makes model calls through a runner, retrying bad replies, and counts calls, tokens and cost."""

    def __init__(self, runner: Runner, sleep: Callable[[float], None], environ: Mapping[str, str]):
        self._runner = runner
        self._sleep = sleep
        self._env = {**environ, "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}
        self._lock = threading.Lock()
        self.stats = {"llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cost_usd": 0.0}
        self.errors: list[str] = []

    def ask(self, label: str, prompt: str, seat: Seat, schema: dict[str, Any], cwd: str | None = None) -> dict[str, Any] | None:
        """The structured output of one call, or None (and an error) after ATTEMPTS bad replies.
        With `cwd` the agent may read it with HUNT_TOOLS; without, it runs with no tools in an empty directory."""
        detail = ""
        for attempt in range(ATTEMPTS):
            if cwd is None:
                with tempfile.TemporaryDirectory(prefix="araxy-agents-") as empty:
                    out = self._runner(command(seat, schema, ""), prompt, empty, self._env)
            else:
                out = self._runner(command(seat, schema, HUNT_TOOLS), prompt, cwd, self._env)
            try:
                doc = json.loads(out)
            except (ValueError, RecursionError):
                doc = None
            self._count(doc)
            if isinstance(doc, dict) and not doc.get("is_error") and isinstance(doc.get("structured_output"), dict):
                return doc["structured_output"]
            detail = " ".join(str(doc.get("result", "") if isinstance(doc, dict) else out).split())[:300]
            if attempt + 1 < ATTEMPTS:
                self._sleep(20 * (attempt + 1))
        with self._lock:
            self.errors.append(f"{label}: no usable reply after {ATTEMPTS} attempts: {detail}")
        return None

    def _count(self, doc: Any) -> None:
        usage = doc.get("usage") if isinstance(doc, dict) and isinstance(doc.get("usage"), dict) else {}
        cost = doc.get("total_cost_usd") if isinstance(doc, dict) else None
        with self._lock:
            self.stats["llm_calls"] += 1
            self.stats["prompt_tokens"] += sum(_count(usage.get(k)) for k in
                                               ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
            self.stats["completion_tokens"] += _count(usage.get("output_tokens"))
            if _number(cost):
                self.stats["cost_usd"] += float(cost)


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def review(
    repo: str | Path,
    base: str,
    head: str,
    *,
    about: str = "",
    settings: Settings = Settings(),
    runner: Runner = run_process,
    sleep: Callable[[float], None] = time.sleep,
    environ: Mapping[str, str] | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> ScanResult:
    """Review the change base...head of the git repository at `repo` with the agent pipeline."""
    started = time.monotonic()
    weights = settings.weights or Weights.load()
    calls = _Calls(runner, sleep, os.environ if environ is None else environ)
    work = Path(tempfile.mkdtemp(prefix="araxy-agents-")).resolve()
    try:
        tree = work / "repo"
        snapshot(Path(repo), base, head, about, tree)
        lenses = [LENSES[name] for name in settings.lenses]
        with ThreadPoolExecutor(max_workers=settings.concurrency) as pool:

            def hunt(batch: Sequence[Lens], known: str = "") -> list[Comment]:
                def one(lens: Lens) -> list[Comment]:
                    prompt = _lens_prompt(lens.prompt).format(title=about, known=known)
                    out = calls.ask(f"lens {lens.name}", prompt, settings.seats[lens.seat], HUNT_SCHEMA, str(tree))
                    found = _comments(lens.name, out, tree)
                    progress(f"araxy: lens {lens.name}: {len(found)} findings")
                    return found
                return [c for found in pool.map(one, batch) for c in found]

            comments = hunt([lens for lens in lenses if not lens.needs_known])
            defects = merge(comments, calls, settings.seats["primary"])
            later = [lens for lens in lenses if lens.needs_known]
            if later:
                comments += hunt(later, _known(defects))
                defects = merge(comments, calls, settings.seats["primary"])
            progress(f"araxy: {len(comments)} comments merged into {len(defects)} defects")
            rank(defects, about, calls, [settings.seats[s] for s in RANKERS], pool)
        calibrate(defects, weights)
        posted = sorted((d for d in defects if d.p >= settings.threshold), key=lambda d: -d.p)
        findings = [_finding(n, d, len(lenses)) for n, d in enumerate(posted, 1)]
        stats: dict[str, Any] = {
            **calls.stats,
            "cost_usd": round(calls.stats["cost_usd"], 4),
            "seconds": round(time.monotonic() - started, 3),
            "lenses": list(settings.lenses),
            "comments": len(comments),
            "defects": len(defects),
            "posted": len(posted),
            "agent_scores": {f.id: {"p": round(d.p, 4), "importance": round(d.importance, 4), "support": d.support}
                             for f, d in zip(findings, posted)},
        }
        return ScanResult(findings=findings, stats=stats, errors=list(calls.errors))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def snapshot(repo: Path, base: str, head: str, about: str, into: Path) -> None:
    """Write the head tree of base...head to `into` (no .git), with .araxy-pr/diff.patch, title.txt,
    and base/<path> holding the version of each changed file at the merge base. The whole repository
    is snapshotted even when `repo` is one of its subdirectories."""
    _check_ref(base)
    _check_ref(head)
    repo = Path(_git(repo, "rev-parse", "--show-toplevel").decode().strip())
    since = _git(repo, "merge-base", base, head).decode().strip()
    archive = into.parent / "head.tar"
    _git(repo, "archive", "--format=tar", f"--output={archive}", f"{head}^{{commit}}")
    into.mkdir(parents=True)
    with tarfile.open(archive) as tar:
        tar.extractall(into, filter=_safe_member)
    archive.unlink()
    pr = into / ".araxy-pr"
    if pr.is_symlink() or pr.is_file():
        pr.unlink()
    elif pr.exists():
        shutil.rmtree(pr)
    (pr / "base").mkdir(parents=True)
    (pr / "diff.patch").write_bytes(_git(repo, "diff", "--no-color", "--no-ext-diff", "--no-textconv", since, head))
    (pr / "title.txt").write_text(about + "\n")
    names = _git(repo, "diff", "--name-only", "-z", "--no-renames", since, head).decode("utf-8", "surrogateescape")
    for name in filter(None, names.split("\0")):
        parts = Path(name).parts
        if Path(name).is_absolute() or ".." in parts:
            continue
        found = run_git(repo, ["cat-file", "blob", f"{since}:{name}"], timeout=GIT_TIMEOUT)
        if found.returncode == 0:
            out = pr / "base" / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(found.stdout)


def _safe_member(member: tarfile.TarInfo, path: str) -> tarfile.TarInfo | None:
    """tarfile's "data" filter, skipping (not failing on) a member it refuses, such as a link out of the tree."""
    try:
        return tarfile.data_filter(member, path)
    except tarfile.FilterError:
        return None


def _git(repo: Path, *args: str) -> bytes:
    try:
        done = run_git(repo, list(args), timeout=GIT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git {args[0]}: {exc}") from None
    if done.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()}")
    return done.stdout


def _lens_prompt(name: str) -> str:
    return resources.files(__package__).joinpath("lenses", f"{name}.txt").read_text()


def _comments(lens: str, out: dict[str, Any] | None, tree: Path) -> list[Comment]:
    """The well-formed findings of one lens reply, with paths made relative to the snapshot."""
    items = out.get("findings") if out else None
    found = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        path, line, title = item.get("file"), item.get("line"), item.get("title")
        if not (isinstance(path, str) and path.strip() and isinstance(title, str)):
            continue
        path = path.strip()
        prefix = str(tree) + "/"
        path = path[len(prefix):] if path.startswith(prefix) else path
        while path.startswith("./"):
            path = path[2:]
        confidence = item.get("confidence")
        found.append(Comment(
            lens=lens,
            file=path,
            line=line if isinstance(line, int) and not isinstance(line, bool) else 0,
            title=title,
            description=item.get("description") if isinstance(item.get("description"), str) else "",
            severity=item.get("severity") if item.get("severity") in ("critical", "high", "medium", "low") else "low",
            confidence=min(max(float(confidence), 0.0), 1.0) if _number(confidence) else 0.0,
        ))
    return found


def merge(pool: list[Comment], calls: _Calls, seat: Seat) -> list[Defect]:
    """Group the pooled comments by defect with one call; each comment stands alone if the call fails.
    Ordered by support, then the lead's confidence."""
    groups = [[i] for i in range(len(pool))]
    if len(pool) > 1:
        items = "\n\n".join(f"[{i}] {c.text()}" for i, c in enumerate(pool))
        prompt = MERGE_PROMPT.format(n=len(pool), last=len(pool) - 1, items=items)
        out = calls.ask("merge", prompt, Seat(seat.model, None), MERGE_SCHEMA)
        if out:
            seen: set[int] = set()
            fixed = []
            for group in out.get("groups") or []:
                if not isinstance(group, dict) or not isinstance(group.get("members"), list):
                    continue
                best = group.get("best")
                members = [i for i in group["members"]
                           if isinstance(i, int) and 0 <= i < len(pool) and i not in seen]
                seen.update(members)
                if members:
                    fixed.append([best, *(i for i in members if i != best)] if best in members else members)
            groups = fixed + [[i] for i in range(len(pool)) if i not in seen]
    defects = [Defect([pool[i] for i in group]) for group in groups]
    defects.sort(key=lambda d: (-d.support, -d.lead.confidence))
    return defects


def _known(defects: Sequence[Defect]) -> str:
    return "\n".join(f"{i}. `{d.lead.file}` line {d.lead.line}: {d.lead.title.strip()}"
                     for i, d in enumerate(defects, 1)) or "(none)"


def rank(defects: list[Defect], about: str, calls: _Calls, rankers: Sequence[Seat], pool: ThreadPoolExecutor) -> None:
    """Set each defect's importance: per ranker, the mean of RANK_REPEATS scores; then the mean over
    the rankers that scored it (-1 when none did)."""
    if not defects:
        return
    items = "\n\n".join(f"[{i}] {d.lead.text()}" for i, d in enumerate(defects))
    prompt = RANK_PROMPT.format(title=about, extra="", items=items)
    jobs = [(r, seat) for r, seat in enumerate(rankers) for _ in range(RANK_REPEATS)]
    replies = list(pool.map(lambda job: (job[0], _scores(calls.ask(f"ranker {job[1].model}", prompt, job[1], RANK_SCHEMA))), jobs))
    for i, defect in enumerate(defects):
        means = []
        for r in range(len(rankers)):
            vals = [scores[i] for who, scores in replies if who == r and i in scores]
            if vals:
                means.append(sum(vals) / len(vals))
        defect.importance = sum(means) / len(means) if means else -1.0


def _scores(out: dict[str, Any] | None) -> dict[int, float]:
    items = out.get("scores") if out else None
    return {s["id"]: float(s["p"]) for s in items if isinstance(s, dict) and isinstance(s.get("id"), int)
            and not isinstance(s["id"], bool) and _number(s.get("p"))} if isinstance(items, list) else {}


def calibrate(defects: list[Defect], weights: Weights) -> None:
    """Set each defect's p from fit.py's features."""
    top = max([d.support for d in defects] or [1])
    order = sorted(range(len(defects)), key=lambda i: -defects[i].importance)
    position = {i: r for r, i in enumerate(order)}
    for i, d in enumerate(defects):
        x = (1.0, max(d.importance, 0.0), d.support / weights.npass, 1.0 / (1 + position[i]), d.support / max(top, 1))
        d.p = 1 / (1 + math.exp(-sum(w * v for w, v in zip(weights.weights, x))))


def _finding(n: int, d: Defect, lenses: int) -> Finding:
    lead = d.lead
    return Finding(
        id=f"ARX-{n:03d}",
        title=lead.title.strip(),
        cwe="",
        severity=lead.severity,  # type: ignore[arg-type]
        confidence=lead.confidence,
        file=lead.file,
        line=lead.line,
        end_line=lead.line,
        description=lead.description.strip(),
        impact="",
        reproduction="",
        fix="",
        trace=[f"agents: p {d.p:.2f}, importance {d.importance:.2f}, found by {d.support} of {lenses} lenses",
               *(f"{m.lens}: `{m.file}` line {m.line}: {m.title.strip()}" for m in d.members)],
        introduced_by_change=True,
        category=lead.lens,
    )
