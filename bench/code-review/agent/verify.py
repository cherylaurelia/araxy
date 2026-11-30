"""Check every finding of a run against the code with a sealed agent, and record its verdict.

usage: verify.py OUT_TAG IN_TAG [--model M] [--effort E] [--jobs N]
Each finding of martian/runs/IN_TAG/<key>.json gets verdict, v_severity, introduced and evidence fields
(the fp_check prompt: look for what makes the claim harmless). Nothing is dropped here; post.py filters.
"""
import json, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent_review as ar  # noqa: E402
import fp_check as fc  # noqa: E402

R = ar.M / "runs"


def main():
    args = sys.argv[1:]
    opt = lambda name, default: args[args.index(name) + 1] if name in args else default
    out_tag, in_tag = args[0], args[1]
    model, effort, jobs = opt("--model", "claude-opus-5-5"), opt("--effort", "high"), int(opt("--jobs", "6"))
    man = ar.manifest()
    out = R / out_tag; out.mkdir(parents=True, exist_ok=True)
    jobs_list = []
    docs = {}
    for p in sorted((R / in_tag).glob("*.json")):
        if p.name.startswith("SCORE") or p.name.endswith(".raw.json"): continue
        key = p.stem
        if (out / p.name).exists(): continue
        docs[key] = json.loads(p.read_text())
        ar.snapshot(key, man[key])
        jobs_list += [(key, i) for i in range(len(docs[key]["findings"]))]

    def one(job):
        key, i = job
        f = docs[key]["findings"][i]
        comment = f"`{f.get('file')}` line {f.get('line')}: {f.get('title', '').strip()} {f.get('description', '').strip()}"
        repo = ar.SNAP / key / "repo"
        res, doc = ar.run_claude(fc.PROMPT.format(title=man[key].get("title", ""), comment=comment), repo, model, effort, fc.SCHEMA)
        res = res or {"verdict": "error", "evidence": str(doc.get("result"))[:300]}
        return job, res, doc.get("total_cost_usd") or 0

    cost = 0.0
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for (key, i), res, c in pool.map(one, jobs_list):
            f = docs[key]["findings"][i]
            f.update(verdict=res.get("verdict"), v_severity=res.get("severity"), introduced=res.get("introduced_by_pr"),
                     evidence=res.get("evidence"))
            cost += c
    for key, doc in docs.items():
        (out / f"{key}.json").write_text(json.dumps(doc, indent=1))
        print(f"{key:<26} " + " ".join(f"{f['verdict'][:4]}/{f.get('support', 1)}" for f in doc["findings"]), flush=True)
    print(f"verified {len(jobs_list)} findings, notional cost ${cost:.2f}")


if __name__ == "__main__":
    main()
