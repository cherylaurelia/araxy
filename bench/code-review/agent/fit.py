"""Calibrate P(a finding matches the answer key) from its features, with leave-one-repo-out predictions.

usage: fit.py OUT_TAG IN_TAG   (IN_TAG must be judged: martian/runs/IN_TAG/SCORE-cc:claude-opus-4-5.json)
Adds p_cv (predicted by a model fitted without the finding's repository) and p_all (fitted on every repository).
Features: importance, support / max support, the finding's rank by importance within its PR, and a bias.
Plain-Python logistic regression with a small L2 penalty, so the result has no dependencies.
"""
import json, math, sys
from pathlib import Path

M = Path(__file__).resolve().parents[1] / "martian"; sys.path.insert(0, str(M))
from judge import candidates_of, golden  # noqa: E402


SEV = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
RICH = "--rich" in sys.argv
NPASS = 6


def features(doc):
    fs = doc["findings"]
    top = max([f.get("support", 1) for f in fs] or [1])
    order = sorted(range(len(fs)), key=lambda i: -fs[i].get("importance", 0))
    rank = {i: r for r, i in enumerate(order)}
    rows = []
    for i, f in enumerate(fs):
        x = [1.0, max(f.get("importance", 0), 0), f.get("support", 1) / NPASS, 1.0 / (1 + rank[i]), f.get("support", 1) / max(top, 1)]
        if RICH:
            mem = f.get("members") or [f]
            srcs = {m.get("source", "") for m in mem}
            x += [math.log1p(len(mem)) / math.log(20), max(m.get("confidence", 0) for m in mem),
                  sum(SEV.get(m.get("severity"), 0.25) for m in mem) / len(mem),
                  1.0 if any("security" in s for s in srcs) else 0.0, 1.0 if any("details" in s for s in srcs) else 0.0]
        rows.append(x)
    return rows


def fit(X, y, l2=0.5, steps=4000, lr=0.5):
    w = [0.0] * len(X[0])
    n = len(X)
    for _ in range(steps):
        g = [0.0] * len(w)
        for x, t in zip(X, y):
            p = 1 / (1 + math.exp(-sum(a * b for a, b in zip(w, x))))
            for j, xj in enumerate(x):
                g[j] += (p - t) * xj
        for j in range(len(w)):
            g[j] = g[j] / n + (l2 * w[j] / n if j else 0)
            w[j] -= lr * g[j]
    return w


def predict(w, x):
    return 1 / (1 + math.exp(-sum(a * b for a, b in zip(w, x))))


def main():
    global NPASS
    out_tag, in_tag = sys.argv[1], sys.argv[2]
    if "--npass" in sys.argv:
        NPASS = int(sys.argv[sys.argv.index("--npass") + 1])
    run = M / "runs" / in_tag
    det = json.loads((run / "SCORE-cc:claude-opus-4-5.json").read_text())["detail"]
    gold = golden()
    rows, docs = [], {}
    for key in det:
        doc = json.loads((run / f"{key}.json").read_text()); docs[key] = doc
        hit = set(det[key]["true_candidates"])
        for f, x in zip(doc["findings"], features(doc)):
            t = candidates_of({"findings": [f]})
            rows.append((key, gold[key]["repo"], f, x, 1.0 if t and t[0] in hit else 0.0))
    repos = sorted({r[1] for r in rows})
    for repo in repos:
        train = [r for r in rows if r[1] != repo]
        w = fit([r[3] for r in train], [r[4] for r in train])
        for r in rows:
            if r[1] == repo:
                r[2]["p_cv"] = round(predict(w, r[3]), 4)
    w = fit([r[3] for r in rows], [r[4] for r in rows])
    for r in rows:
        r[2]["p_all"] = round(predict(w, r[3]), 4)
    out = M / "runs" / out_tag; out.mkdir(parents=True, exist_ok=True)
    print("weights (bias, importance, support/n, 1/(1+rank), support/max" + (", log members, max conf, mean sev, security, details" if RICH else "") + "):", [round(v, 2) for v in w])
    (out / "MODEL.json").write_text(json.dumps({"weights": w, "rich": RICH, "npass": NPASS}))
    for key, doc in docs.items():
        (out / f"{key}.json").write_text(json.dumps(doc, indent=1))
    (out / "SCORE-cc:claude-opus-4-5.json").write_text((run / "SCORE-cc:claude-opus-4-5.json").read_text())
    print(f"{len(rows)} findings, {int(sum(r[4] for r in rows))} positives, repos {repos}")


if __name__ == "__main__":
    main()
