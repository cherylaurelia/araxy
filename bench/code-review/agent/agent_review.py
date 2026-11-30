"""Review benchmark PRs with a plain Claude Code agent inside a sealed snapshot.

usage: agent_review.py TAG KEY[,KEY...]|dev|test|fresh|tune [--model M] [--effort E] [--jobs N] [--prompt FILE]

Each PR gets a snapshot: the head tree exported with `git archive` (no .git, so no other PRs' code and
no later fixes), plus .araxy-pr/diff.patch, .araxy-pr/title.txt and .araxy-pr/base/<path> for the
pre-PR versions of changed files. The agent runs with only Read, Grep and Glob, in --restricted mode
(file tools confined to the snapshot), with no MCP servers, settings, skills or memory.
Writes martian/runs/TAG/<key>.json in the `araxy pr --format json` shape so judge.py can score it.
"""
import fcntl, json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

A = Path(__file__).parent
M = Path(__file__).resolve().parents[1] / "martian"
SNAP = A / "snap"
sys.path.insert(0, str(M))
from judge import golden, key_of  # noqa: E402

HELD = "cal.com-10967,cal.com-22345,discourse-graphite-3,discourse-graphite-4,grafana-106778,grafana-107534,keycloak-33832,keycloak-36882,sentry-67876,sentry-greptile-3".split(",")
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0"]

SCHEMA = {"type": "object", "required": ["findings"], "properties": {"findings": {"type": "array", "items": {
    "type": "object", "required": ["file", "line", "title", "description", "severity", "confidence"],
    "properties": {"file": {"type": "string"}, "line": {"type": "integer"}, "title": {"type": "string"},
                   "description": {"type": "string"},
                   "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                   "confidence": {"type": "number"}}}}}}

DEFAULT_PROMPT = """You are reviewing a pull request. The working directory is the repository at the pull request's head.

Pull request title: {title}
The full diff is in .araxy-pr/diff.patch. The pre-change versions of the changed files are under .araxy-pr/base/ (same relative paths).

Find the real defects this pull request introduces: wrong logic, crashes, broken edge cases, security holes, race conditions, data loss or corruption, broken contracts with callers, missing awaits, wrong error handling, performance traps, and tests that do not test what they claim. Ignore style and naming.

Read the diff, then use Read, Grep and Glob to check the surrounding code, callers and callees before you report anything. Report each defect once, at the line in the head version of the file where it is best fixed. Give a one-sentence title and a description of one to three sentences that says concretely what goes wrong and when. Set confidence (0 to 1) to how sure you are that it is a real defect. Report every defect you believe is real, and leave out ones you checked and found harmless."""


def manifest():
    m = json.loads((M / "manifest.json").read_text())
    return {key_of(u): v for u, v in m.items() if v.get("ok")}


def keys_for(spec):
    gold = golden(); man = manifest()
    usable = [k for k in gold if k in man]
    if spec == "dev": return [k for k in usable if gold[k]["dev"]]
    if spec == "test": return [k for k in usable if k in HELD]
    if spec == "tune": return [k for k in usable if gold[k]["dev"] or k in HELD]
    if spec == "fresh": return [k for k in usable if not gold[k]["dev"] and k not in HELD]
    return spec.split(",")


def snapshot(key, m):
    root = SNAP / key; repo = root / "repo"
    SNAP.mkdir(exist_ok=True)
    with open(SNAP / f"{key}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not (root / "READY").exists():
            _build(root, repo, m)
    return repo


def _build(root, repo, m):
    subprocess.run(["rm", "-rf", str(root)], check=True)
    repo.mkdir(parents=True)
    d = m["dir"]
    subprocess.run(f"{' '.join(GIT)} -C '{d}' archive {m['head']} | tar -x -C '{repo}'", shell=True, check=True)
    pr = repo / ".araxy-pr"; (pr / "base").mkdir(parents=True)
    diff = subprocess.run(GIT + ["-C", d, "diff", m["base"], m["head"]], capture_output=True, text=True, check=True).stdout
    (pr / "diff.patch").write_text(diff)
    (pr / "title.txt").write_text(m.get("title", "") + "\n")
    names = subprocess.run(GIT + ["-C", d, "diff", "--name-only", m["base"], m["head"]], capture_output=True, text=True, check=True).stdout.split()
    for path in names:
        p = subprocess.run(GIT + ["-C", d, "show", f"{m['base']}:{path}"], capture_output=True)
        if p.returncode == 0:
            out = pr / "base" / path; out.parent.mkdir(parents=True, exist_ok=True); out.write_bytes(p.stdout)
    (root / "READY").write_text("ok\n")


def run_claude(prompt, cwd, model, effort, schema, tools="Read,Grep,Glob", timeout=3600):
    """One sealed `claude -p` call; returns (structured_output or None, raw doc)."""
    cmd = ["claude", "-p", "--model", model, "--restricted", "--tools", tools, "--setting-sources", "",
           "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence", "--output-format", "json",
           "--json-schema", json.dumps(schema)]
    if tools:
        cmd += ["--allowedTools", tools]
    if effort:
        cmd += ["--effort", effort]
    env = dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
    doc = {}
    for attempt in range(3):
        p = subprocess.run(cmd, input=prompt, capture_output=True, text=True, cwd=cwd, env=env, timeout=timeout)
        try:
            doc = json.loads(p.stdout)
        except json.JSONDecodeError:
            doc = {"is_error": True, "result": p.stdout[-500:] + p.stderr[-500:]}
        if not doc.get("is_error") and isinstance(doc.get("structured_output"), dict):
            return doc["structured_output"], doc
        time.sleep(20 * (attempt + 1))
    return None, doc


def known_list(tag, key):
    """The findings another run already reported for this PR, as a numbered list for a gap-filling prompt."""
    p = M / "runs" / tag / f"{key}.json"
    fs = json.loads(p.read_text())["findings"] if p.exists() else []
    return "\n".join(f"{i + 1}. `{f.get('file')}` line {f.get('line')}: {f.get('title', '').strip()}" for i, f in enumerate(fs)) or "(none)"


def review(tag, key, m, model, effort, prompt, known=None):
    out_dir = M / "runs" / tag; out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{key}.json"
    if out.exists() and out.stat().st_size > 0:
        return f"{key:<26} cached"
    repo = snapshot(key, m)
    cmd = ["claude", "-p", "--model", model, "--effort", effort, "--restricted", "--tools", "Read,Grep,Glob",
           "--allowedTools", "Read,Grep,Glob", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
           "--no-session-persistence", "--output-format", "json", "--json-schema", json.dumps(SCHEMA)]
    env = dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
    t = time.time()
    for attempt in range(3):
        text_in = prompt.format(title=m.get("title", ""), known=known_list(known, key) if known else "")
        p = subprocess.run(cmd, input=text_in, capture_output=True, text=True,
                           cwd=repo, env=env, timeout=3600)
        try:
            doc = json.loads(p.stdout)
        except json.JSONDecodeError:
            doc = {"is_error": True, "result": p.stdout[-500:] + p.stderr[-500:]}
        so = doc.get("structured_output")
        if not doc.get("is_error") and isinstance(so, dict):
            break
        time.sleep(20 * (attempt + 1))
    (out_dir / f"{key}.raw.json").write_text(json.dumps(doc, indent=1))
    so = doc.get("structured_output") if isinstance(doc.get("structured_output"), dict) else {"findings": []}
    u = doc.get("usage") or {}
    stats = {"seconds": round(time.time() - t, 1), "turns": doc.get("num_turns"), "cost_usd": doc.get("total_cost_usd"),
             "prompt_tokens": u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0),
             "completion_tokens": u.get("output_tokens", 0), "error": bool(doc.get("is_error")) or "structured_output" not in doc}
    out.write_text(json.dumps({"findings": so.get("findings", []), "stats": stats}, indent=1))
    return (f"{key:<26} findings {len(so.get('findings', []))} turns {stats['turns']} tokens {stats['prompt_tokens']}/"
            f"{stats['completion_tokens']} cost ${stats['cost_usd'] or 0:.2f} {stats['seconds']}s error {stats['error']}")


def main():
    args = sys.argv[1:]
    tag, spec = args[0], args[1]
    opt = lambda name, default: args[args.index(name) + 1] if name in args else default
    model, effort, jobs = opt("--model", "claude-opus-5-5"), opt("--effort", "high"), int(opt("--jobs", "5"))
    prompt = Path(opt("--prompt", "")).read_text() if "--prompt" in args else DEFAULT_PROMPT
    known = opt("--known", None)
    man = manifest()
    keys = keys_for(spec)
    for k in keys:
        snapshot(k, man[k])
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for line in pool.map(lambda k: review(tag, k, man[k], model, effort, prompt, known), keys):
            print(line, flush=True)
    total = 0.0
    for k in keys:
        f = M / "runs" / tag / f"{k}.json"
        if f.exists(): total += json.loads(f.read_text())["stats"].get("cost_usd") or 0
    print(f"notional cost ${total:.2f} for {len(keys)} PRs", flush=True)


if __name__ == "__main__":
    main()
