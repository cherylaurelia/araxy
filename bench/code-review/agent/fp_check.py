"""Check whether review comments the judge scored as false are real defects the answer key lacks.

usage: fp_check.py FPS_JSON OUT_JSON [--model M] [--effort E] [--jobs N]
FPS_JSON is a list of [pr_key, candidate_text]. Each check runs a sealed agent (agent_review's snapshot and
flags) that tries to confirm or refute the claim against the code, then gives a verdict.
"""
import json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent_review as ar  # noqa: E402

SCHEMA = {"type": "object", "required": ["verdict", "evidence"], "properties": {
    "verdict": {"type": "string", "enum": ["real_defect", "not_a_defect", "unsure"]},
    "introduced_by_pr": {"type": "boolean"},
    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "none"]},
    "evidence": {"type": "string"}}}

PROMPT = """The working directory is a repository at the head of a pull request titled: {title}
The diff is in .araxy-pr/diff.patch and the pre-change versions of the changed files are under .araxy-pr/base/.

A reviewer left this comment on the pull request:

{comment}

Decide whether the comment describes a real defect. Read the code it points at, then look for whatever would make it harmless: a guard, a caller that never passes the bad value, a test, a framework guarantee. Answer real_defect only if the failure can actually happen, not_a_defect if you found why it cannot, and unsure if you cannot tell. Say whether the pull request introduced it. In evidence, quote the decisive lines with their file paths."""


def check(item, man, model, effort):
    key, comment = item
    repo = ar.snapshot(key, man[key])
    cmd = ["claude", "-p", "--model", model, "--effort", effort, "--restricted", "--tools", "Read,Grep,Glob",
           "--allowedTools", "Read,Grep,Glob", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
           "--no-session-persistence", "--output-format", "json", "--json-schema", json.dumps(SCHEMA)]
    env = dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
    for _ in range(3):
        p = subprocess.run(cmd, input=PROMPT.format(title=man[key].get("title", ""), comment=comment), capture_output=True,
                           text=True, cwd=repo, env=env, timeout=1800)
        try:
            doc = json.loads(p.stdout)
        except json.JSONDecodeError:
            continue
        if isinstance(doc.get("structured_output"), dict):
            return {"key": key, "comment": comment, **doc["structured_output"], "cost_usd": doc.get("total_cost_usd")}
    return {"key": key, "comment": comment, "verdict": "error", "evidence": p.stdout[-300:] + p.stderr[-300:]}


def main():
    args = sys.argv[1:]
    items, out = json.loads(Path(args[0]).read_text()), Path(args[1])
    opt = lambda name, default: args[args.index(name) + 1] if name in args else default
    model, effort, jobs = opt("--model", "claude-opus-5-5"), opt("--effort", "high"), int(opt("--jobs", "4"))
    man = ar.manifest()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        res = list(pool.map(lambda it: check(it, man, model, effort), items))
    out.write_text(json.dumps(res, indent=1))
    for r in res:
        print(f"{r['verdict']:<13} {r.get('severity', ''):<8} {r['key']:<22} {r['comment'][:90]}")
    print("cost $%.2f" % sum(r.get("cost_usd") or 0 for r in res))


if __name__ == "__main__":
    main()
