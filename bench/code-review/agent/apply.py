"""Apply a frozen calibration model (fit.py's MODEL.json) to a ranked run and post the findings with p >= threshold.
usage: apply.py OUT_TAG IN_TAG MODEL_JSON [THRESHOLD]"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import fit  # noqa: E402
R = Path(__file__).resolve().parents[1] / "martian" / "runs"
out_tag, in_tag, model_path = sys.argv[1], sys.argv[2], sys.argv[3]
threshold = float(sys.argv[4]) if len(sys.argv) > 4 else 0.3
model = json.loads(Path(model_path).read_text())
assert not model["rich"], "rich features were rejected"
fit.NPASS = model["npass"]
out = R / out_tag; out.mkdir(parents=True, exist_ok=True)
posted = total = 0
for p in sorted((R / in_tag).glob("*.json")):
    if p.name.startswith(("SCORE", "MODEL")) or p.name.endswith(".raw.json"): continue
    doc = json.loads(p.read_text())
    for f, x in zip(doc["findings"], fit.features(doc)):
        f["p"] = round(fit.predict(model["weights"], x), 4)
    keep = sorted([f for f in doc["findings"] if f["p"] >= threshold], key=lambda f: -f["p"])
    posted += len(keep); total += len(doc["findings"])
    (out / p.name).write_text(json.dumps({"findings": keep, "stats": doc.get("stats", {})}, indent=1))
print(f"posted {posted} of {total} findings at p >= {threshold} with weights {[round(w, 2) for w in model['weights']]}")
