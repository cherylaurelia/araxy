"""Score how likely each finding of a PR is a defect an experienced reviewer would flag, seeing all of them at once.

usage: rank.py OUT_TAG IN_TAG [--model M] [--effort E] [--jobs N] [--tools]
Adds `importance` (0 to 1) to every finding. With --tools the ranker can read the sealed snapshot.
"""
import json, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent_review as ar  # noqa: E402

R = ar.M / "runs"
SCHEMA = {"type": "object", "required": ["scores"], "properties": {"scores": {"type": "array", "items": {
    "type": "object", "required": ["id", "p"], "properties": {"id": {"type": "integer"}, "p": {"type": "number"}}}}}}
PROMPT = """A pull request titled "{title}" received the review comments below, numbered from 0. Several automated reviewers wrote them, so some are wrong, minor or about code the pull request did not change.

For each comment, estimate the probability (0 to 1) that an experienced reviewer of this codebase, reading the pull request carefully, would flag the same issue as a real defect introduced by this pull request. Real, user-visible failures in the code the pull request changes score high. Speculative, cosmetic, pre-existing, or defensive-coding remarks score low. Judge each comment on its merits; the scores need not sum to anything.
{extra}
{items}"""
PROMPT2 = """A pull request titled "{title}" received the review comments below, numbered from 0. Several automated reviewers wrote them, so some are wrong, duplicated, or about code the pull request did not change.

For each comment, estimate the probability (0 to 1) that a careful human reviewer of this pull request flagged the same issue. Careful reviewers flag concrete problems in the changed code: real failures of any severity, and also small concrete mistakes such as dead or unreachable code, wrong messages or docs, missing cleanup, wrong comparisons, and tests that do not cover the change. They rarely flag speculative risks, defensive-coding wishes, style, or problems that existed before the pull request. Judge each comment on its merits; the scores need not sum to anything.
{extra}
{items}"""


def text(f, i):
    s = f"[{i}] `{f.get('file')}` line {f.get('line')}: {f.get('title', '').strip()} {f.get('description', '').strip()}"
    if f.get("evidence"):
        s += f"\n    Checker's notes ({f.get('verdict')}): {f['evidence'][:600]}"
    return s


def main():
    args = sys.argv[1:]
    opt = lambda name, default: args[args.index(name) + 1] if name in args else default
    out_tag, in_tag = args[0], args[1]
    model, effort, jobs, tools = opt("--model", "claude-opus-5-5"), opt("--effort", "high"), int(opt("--jobs", "6")), "--tools" in args
    template, repeats = (PROMPT2 if "--v2" in args else PROMPT), int(opt("--n", "1"))
    man = ar.manifest()
    out = R / out_tag; out.mkdir(parents=True, exist_ok=True)
    keys = [p.stem for p in sorted((R / in_tag).glob("*.json")) if not p.name.startswith("SCORE") and not p.name.endswith(".raw.json")]

    def one(key):
        doc = json.loads((R / in_tag / f"{key}.json").read_text())
        fs = doc["findings"]
        if fs:
            extra = "You can read the repository at the pull request's head; the diff is in .araxy-pr/diff.patch.\n" if tools else ""
            prompt = template.format(title=man[key].get("title", ""), extra=extra, items="\n\n".join(text(f, i) for i, f in enumerate(fs)))
            runs = []
            for _ in range(repeats):
                if tools:
                    res, _ = ar.run_claude(prompt, ar.snapshot(key, man[key]), model, effort, SCHEMA)
                else:
                    with tempfile.TemporaryDirectory() as cwd:
                        res, _ = ar.run_claude(prompt, cwd, model, effort, SCHEMA, tools="")
                if res:
                    runs.append({s["id"]: s["p"] for s in res.get("scores", [])})
            for i, f in enumerate(fs):
                vals = [r[i] for r in runs if i in r]
                f["importance"] = float(sum(vals) / len(vals)) if vals else -1.0
        (out / f"{key}.json").write_text(json.dumps(doc, indent=1))
        return f"{key:<26} " + " ".join(f"{f['importance']:.2f}" for f in fs)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for line in pool.map(one, keys):
            print(line, flush=True)


if __name__ == "__main__":
    main()
