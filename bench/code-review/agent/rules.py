"""Score posting rules on a run whose findings were all judged once (judge answers are cached, so this is free).
usage: rules.py IN_TAG "RULE" ["RULE" ...]   prints core P/R/F1 per rule for every PR group judge.py reports."""
import subprocess, sys
from pathlib import Path
A = Path(__file__).parent; M = Path(__file__).resolve().parents[1] / "martian"
in_tag = sys.argv[1]
for i, spec in enumerate(sys.argv[2:]):
    tmp = f"_rule-{in_tag}-{i}"
    rule, *top = spec.split(" | ")   # "RULE | K | SORT_EXPR" keeps the top K per PR
    subprocess.run([sys.executable, "-I", str(A / "post.py"), tmp, in_tag, rule, *top], check=True, capture_output=True)
    p = subprocess.run([sys.executable, "-I", str(M / "judge.py"), str(M / "runs" / tmp), "--judge", "cc:claude-opus-4-5"],
                       capture_output=True, text=True)
    lines = [l for l in p.stdout.splitlines() if "core:" in l or "new calls" in l]
    print(f"{spec}\n   " + "\n   ".join(lines), flush=True)
    subprocess.run(["rm", "-rf", str(M / "runs" / tmp)])
