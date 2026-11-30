"""Keep the findings that pass a rule, as a judge.py-readable run.
usage: post.py OUT_TAG IN_TAG RULE [TOPK SORT_EXPR]   (RULE: a Python expression over a finding's fields, e.g. "verdict == 'real_defect'";
with TOPK, keep at most TOPK per PR by descending SORT_EXPR)"""
import json, sys
from pathlib import Path
R = Path(__file__).resolve().parents[1] / "martian" / "runs"
out_tag, in_tag, rule = sys.argv[1], sys.argv[2], sys.argv[3]
out = R / out_tag; out.mkdir(parents=True, exist_ok=True)
kept = total = 0
for p in sorted((R / in_tag).glob("*.json")):
    if p.name.startswith(("SCORE", "MODEL")) or p.name.endswith(".raw.json"): continue
    doc = json.loads(p.read_text())
    env = lambda f: {"support": 1, "verdict": None, "confidence": 0, "importance": 0, **f}
    keep = [f for f in doc["findings"] if eval(rule, {}, env(f))]
    if len(sys.argv) > 5:
        keep = sorted(keep, key=lambda f: -eval(sys.argv[5], {}, env(f)))[:int(sys.argv[4])]
    kept += len(keep); total += len(doc["findings"])
    (out / p.name).write_text(json.dumps({"findings": keep, "stats": doc.get("stats", {})}, indent=1))
print(f"kept {kept} of {total} findings -> {out}")
