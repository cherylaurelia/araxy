"""Merge findings from several hunt runs into one finding per underlying defect.

usage: cluster.py OUT_TAG TAG [TAG...] [--model M] [--jobs N]
For each PR, a model (no tools) groups the pooled comments by root cause. Each group becomes one finding:
the member with the highest confidence speaks for it, and `support` counts the distinct runs that found it.
Writes martian/runs/OUT_TAG/<key>.json (judge.py-readable) with members kept for later stages.
"""
import json, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent_review as ar  # noqa: E402

R = ar.M / "runs"
SCHEMA = {"type": "object", "required": ["groups"], "properties": {"groups": {"type": "array", "items": {
    "type": "array", "items": {"type": "integer"}}}}}
SCHEMA2 = {"type": "object", "required": ["groups"], "properties": {"groups": {"type": "array", "items": {
    "type": "object", "required": ["members", "best"], "properties": {
        "members": {"type": "array", "items": {"type": "integer"}}, "best": {"type": "integer"}}}}}}
PROMPT2 = """Below are {n} review comments that several reviewers left on one pull request, numbered from 0.
Group the comments that describe the same defect: the same root cause, where one fix would resolve all of them, even when they are worded differently or point at different lines. Comments about different defects stay in different groups, even when they sit on the same line or in the same function. When one comment mentions two separate problems, put it with the group of its main problem. Every number from 0 to {last} must appear in exactly one group.
For each group, name as "best" the member that states the defect most completely and concretely: what is wrong, where, and what goes wrong as a result.

{items}"""
PROMPT = """Below are {n} review comments that several reviewers left on one pull request, numbered from 0.
Group the comments that describe the same underlying defect: the same root cause, even when they are worded differently or point at different lines. Comments about different defects stay in different groups, even when they sit on the same line. Every number from 0 to {last} must appear in exactly one group.

{items}"""


def text(f):
    return f"`{f.get('file')}` line {f.get('line')}: {f.get('title', '').strip()} {f.get('description', '').strip()}"


def cluster(key, tags, model, v2=False):
    pool = []
    for t in tags:
        p = R / t / f"{key}.json"
        if p.exists():
            pool += [dict(f, source=t) for f in json.loads(p.read_text())["findings"]]
    groups = [[i] for i in range(len(pool))]
    if len(pool) > 1:
        items = "\n\n".join(f"[{i}] {text(f)}" for i, f in enumerate(pool))
        with tempfile.TemporaryDirectory() as cwd:
            if v2:
                out, _ = ar.run_claude(PROMPT2.format(n=len(pool), last=len(pool) - 1, items=items), cwd, model, None, SCHEMA2, tools="")
            else:
                out, _ = ar.run_claude(PROMPT.format(n=len(pool), last=len(pool) - 1, items=items), cwd, model, None, SCHEMA, tools="")
        if out:
            seen, fixed = set(), []
            for g in out["groups"]:
                members, best = (g["members"], g.get("best")) if v2 else (g, None)
                members = [i for i in members if 0 <= i < len(pool) and i not in seen]
                seen.update(members)
                if members:
                    fixed.append(([best] + [i for i in members if i != best]) if best in members else members)
            groups = fixed + [[i] for i in range(len(pool)) if i not in seen]
    findings = []
    for g in groups:
        members = [pool[i] for i in g]
        lead = members[0] if v2 else max(members, key=lambda f: f.get("confidence", 0))
        findings.append(dict(lead, support=len({m["source"] for m in members}), members=members))
    findings.sort(key=lambda f: (-f["support"], -f.get("confidence", 0)))
    return key, findings, len(pool)


def main():
    args = sys.argv[1:]
    opt = lambda name, default: args[args.index(name) + 1] if name in args else default
    flags = {"--model", "--jobs"}
    v2 = "--v2" in args
    args = [a for a in args if a != "--v2"]
    tags = [a for i, a in enumerate(args[1:], 1) if a not in flags and args[i - 1] not in flags]
    out_tag, model, jobs = args[0], opt("--model", "claude-sonnet-5-5"), int(opt("--jobs", "6"))
    keys = sorted({p.stem for t in tags for p in (R / t).glob("*.json")
                   if not p.name.startswith("SCORE") and not p.name.endswith(".raw.json")})
    out = R / out_tag; out.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for key, findings, n in pool.map(lambda k: cluster(k, tags, model, v2), keys):
            (out / f"{key}.json").write_text(json.dumps({"findings": findings, "stats": {}}, indent=1))
            print(f"{key:<26} {n} comments -> {len(findings)} defects, support {[f['support'] for f in findings]}", flush=True)


if __name__ == "__main__":
    main()
