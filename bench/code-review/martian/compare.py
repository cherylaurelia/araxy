"""Score every tool in Martian's published results on the same pull requests as one judged run.

usage: compare.py RUN_DIR [--judge MODEL]
RUN_DIR holds one report per pull request and SCORE-<judge>.json from judge.py. The other tools'
per-pull-request tp/fp/fn come from data/dashboard.json (fetch_data.sh), Opus 4.5 judge, core profile.
Prints every tool ranked by F2 on those pull requests, then a paired bootstrap of F1 differences.
"""
import json, random, sys
from pathlib import Path

M = Path(__file__).parent; sys.path.insert(0, str(M))
from judge import PROFILES, golden, key_of  # noqa: E402

run = Path(sys.argv[1])
judge_model = sys.argv[sys.argv.index("--judge") + 1] if "--judge" in sys.argv else "cc:claude-opus-4-5"
detail = json.loads((run / f"SCORE-{judge_model.replace('/', '_')}.json").read_text())["detail"]
gold, cats = golden(), PROFILES["core"]
ours = {}
for key, v in detail.items():
    core = [g["comment"] for g in gold[key]["comments"] if g["category"] in cats]
    tp = sum(c in v["matched"] for c in core)
    ours[key] = (tp, len(v["false_positives"]), len(core) - tp)
dash = json.loads((M / "data" / "dashboard.json").read_text())
board = dash["models"]["anthropic_claude-opus-4-5-20251101"]
names = dash.get("tool_display_names", {})
per_tool = {}
for p in board["prs"]:
    key = key_of(p["url"])
    if key in ours:
        for tool, m in p["tool_metrics"].items():
            c = m.get("core")
            if c:
                per_tool.setdefault(tool, {})[key] = (c["tp"], c["fp"], c["fn"])

def score(rows, beta=1.0):
    tp = sum(r[0] for r in rows); fp = sum(r[1] for r in rows); fn = sum(r[2] for r in rows)
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return 100 * (1 + beta * beta) * p * r / (beta * beta * p + r) if p + r else 0.0, 100 * p, 100 * r

keys = sorted(ours)
table = [("this run", [ours[k] for k in keys])]
table += [(names.get(t, t), [per_tool[t][k] for k in keys if k in per_tool[t]]) for t in per_tool]
print(f"{len(keys)} pull requests, core profile\n")
print(f"{'#':>2}  {'tool':<26} {'F2':>5} {'F1':>5} {'P':>5} {'R':>5}  PRs")
ranked = sorted(table, key=lambda t: -score(t[1], 2)[0])
for i, (name, rows) in enumerate(ranked, 1):
    f2 = score(rows, 2)[0]; f1, p, r = score(rows)
    print(f"{i:>2}  {name:<26} {f2:5.1f} {f1:5.1f} {p:5.1f} {r:5.1f}  {len(rows)}")

random.seed(1)
samples = [[random.choice(keys) for _ in keys] for _ in range(10000)]
print("\npaired bootstrap, F1 of this run minus the tool's (10,000 resamples of the pull requests)")
for tool in sorted(per_tool, key=lambda t: -score([per_tool[t][k] for k in keys if k in per_tool[t]], 2)[0]):
    if not all(k in per_tool[tool] for k in keys):
        continue
    th = per_tool[tool]
    base = score([ours[k] for k in keys])[0] - score([th[k] for k in keys])[0]
    diffs = sorted(score([ours[k] for k in s])[0] - score([th[k] for k in s])[0] for s in samples)
    ahead = sum(d > 0 for d in diffs) / len(diffs)
    print(f"  {names.get(tool, tool):<26} {base:+5.1f}  95% [{diffs[250]:+.1f}, {diffs[9750]:+.1f}]  this run ahead in {100 * ahead:.0f}%")
