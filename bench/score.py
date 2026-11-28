"""Score araxy JSON reports of the benchmark apps against their answer keys.
usage: python3 bench/score.py RESULTS_DIR bench/apps   (RESULTS_DIR holds <app>.json)"""
import json, sys
from pathlib import Path

def overlaps(a, b, c, d):
    return a <= d and c <= b

def score(report, truth):
    vulns, safe = truth["vulnerabilities"], truth["safe"]
    hit = {v["id"]: None for v in vulns}
    false_alarms = []
    for f in report["findings"]:
        lo, hi = sorted((f["line"], f.get("end_line") or f["line"]))
        spots = [(f["file"], lo, hi)] + [(e["file"], e["line"], e["line"]) for e in f.get("evidence", [])]
        match = None
        for v in vulns:
            spans = [(v["file"], v["start_line"], v["end_line"])]
            if v.get("sink_file"):
                spans.append((v["sink_file"], v["sink_start_line"], v["sink_end_line"]))
            # the finding's own location decides; evidence lines are not enough on their own
            if any(spots[0][0] == sf and overlaps(spots[0][1], spots[0][2], a, b) for sf, a, b in spans):
                match = v
                break
        if match is None:
            where = "elsewhere"
            for s in safe:
                if spots[0][0] == s["file"] and overlaps(spots[0][1], spots[0][2], s["start_line"], s["end_line"]):
                    where = "look-alike " + s["function"]
            false_alarms.append((f, where))
        elif hit[match["id"]] is None:
            hit[match["id"]] = f
    return hit, false_alarms

def main(results, apps):
    results, apps = Path(results), Path(apps)
    tot = dict(apps=0, vulns=0, found=0, cwe_ok=0, fa=0, fa_lookalike=0, errors=0, calls=0, ptok=0, ctok=0, secs=0.0, safe=0)
    rows = []
    for app in sorted(p for p in apps.iterdir() if (p / "GROUND_TRUTH.json").exists()):
        rp = results / f"{app.name}.json"
        if not rp.exists():
            continue
        truth = json.loads((app / "GROUND_TRUTH.json").read_text())
        try:
            report = json.loads(rp.read_text())
        except ValueError:
            rows.append(f"{app.name:<22} (no report)"); continue
        hit, fas = score(report, truth)
        found = sum(1 for v in hit.values() if v)
        cwe_ok = sum(1 for v in truth["vulnerabilities"] if hit[v["id"]] and hit[v["id"]].get("cwe") == v["cwe"])
        look = sum(1 for _, w in fas if w.startswith("look-alike"))
        st = report.get("stats", {})
        tot["apps"] += 1; tot["vulns"] += len(hit); tot["found"] += found; tot["cwe_ok"] += cwe_ok
        tot["fa"] += len(fas); tot["fa_lookalike"] += look; tot["errors"] += len(report.get("errors", []))
        tot["calls"] += st.get("llm_calls", 0); tot["ptok"] += st.get("prompt_tokens", 0); tot["ctok"] += st.get("completion_tokens", 0)
        tot["secs"] += st.get("seconds", 0); tot["safe"] += len(truth["safe"])
        missed = ",".join(v["cwe"].replace("CWE-", "") for v in truth["vulnerabilities"] if not hit[v["id"]])
        rows.append(f"{app.name:<22} found {found}/{len(hit)}  false alarms {len(fas)} ({look} on look-alikes)  errors {len(report.get('errors', []))}  missed CWE: {missed or '-'}")
    print("\n".join(rows))
    if tot["apps"]:
        reported = tot["found"] + tot["fa"]
        print(f"TOTAL {tot['apps']} apps: found {tot['found']}/{tot['vulns']} ({100*tot['found']/tot['vulns']:.0f}%), right CWE on {tot['cwe_ok']}, "
              f"false alarms {tot['fa']} ({tot['fa_lookalike']} of {tot['safe']} look-alikes flagged), "
              f"precision {100*tot['found']/reported if reported else 0:.0f}%, errors {tot['errors']}")
        print(f"      calls {tot['calls']}, tokens in/out {tot['ptok']}/{tot['ctok']}, {tot['secs']/60:.1f} min")

if __name__ == "__main__":
    main(*sys.argv[1:3])
