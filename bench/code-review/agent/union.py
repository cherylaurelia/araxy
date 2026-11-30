"""Pool the findings of several runs into one run dir, unmerged, to measure what the passes find together.
usage: union.py OUT_TAG TAG [TAG...]   (tags are folders under martian/runs)"""
import json, sys
from pathlib import Path
R = Path(__file__).resolve().parents[1] / "martian" / "runs"
out = R / sys.argv[1]; out.mkdir(parents=True, exist_ok=True)
keys = {p.stem for t in sys.argv[2:] for p in (R / t).glob("*.json") if not p.name.startswith("SCORE") and not p.name.endswith(".raw.json")}
for k in sorted(keys):
    found = []
    for t in sys.argv[2:]:
        p = R / t / f"{k}.json"
        if p.exists():
            found += [dict(f, source=t) for f in json.loads(p.read_text())["findings"]]
    (out / f"{k}.json").write_text(json.dumps({"findings": found, "stats": {}}, indent=1))
print(len(keys), "PRs pooled into", out)
