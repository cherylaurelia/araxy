"""Match rate of a judged run's findings by feature, to see what separates answer-key bugs from the rest.
usage: feat.py TAG FIELD [FIELD ...]   (needs martian/runs/TAG/SCORE-cc:claude-opus-4-5.json)"""
import json, sys
from collections import defaultdict
from pathlib import Path
M = Path(__file__).resolve().parents[1] / "martian"; sys.path.insert(0, str(M))
from judge import candidates_of  # noqa: E402
run = M / "runs" / sys.argv[1]
det = json.loads((run / "SCORE-cc:claude-opus-4-5.json").read_text())["detail"]
rows = []
for key, d in det.items():
    hit = set(d["true_candidates"])
    for f in json.loads((run / f"{key}.json").read_text())["findings"]:
        t = candidates_of({"findings": [f]})
        if t: rows.append((f, t[0] in hit))
print(f"{len(rows)} findings, {sum(m for _, m in rows)} match a golden")
def bucket(v):
    if isinstance(v, float): return round(v * 5) / 5
    return v
for field in sys.argv[2:]:
    agg = defaultdict(lambda: [0, 0])
    for f, m in rows:
        b = bucket(f.get(field)); agg[b][0] += m; agg[b][1] += 1
    print(f"-- {field}")
    for b in sorted(agg, key=lambda x: (str(type(x)), x if x is not None else -1)):
        n, tot = agg[b][1], agg[b]
        print(f"   {str(b):<14} {tot[0]:>3}/{tot[1]:<3} = {100 * tot[0] / tot[1]:.0f}%")
