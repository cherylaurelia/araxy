"""Score araxy JSON reports of the benchmark apps against their answer keys.
usage: python3 bench/score.py RESULTS_DIR bench/apps   (RESULTS_DIR holds <app>.json)"""
import json, sys
from math import sqrt
from pathlib import Path

def wilson(k, n, z=1.96):
    """A 95% score interval (low, high) for k successes in n trials, as fractions in [0, 1]."""
    if n <= 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = z / denom * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, centre - margin), min(1.0, centre + margin)


def ci(k, n):
    low, high = wilson(k, n)
    return f"95% CI {100 * low:.0f}-{100 * high:.0f}%"


def overlaps(a, b, c, d):
    return a <= d and c <= b

def _inside(spot, span):
    return spot is not None and span is not None and spot[0] == span[0] and overlaps(spot[1], spot[2], span[1], span[2])


def _spans(v):
    """(entry span, sink span) of a planted flaw: where its input comes in, where the damage is done."""
    entry = (v["file"], v["start_line"], v["end_line"])
    sink = (v["sink_file"], v["sink_start_line"], v["sink_end_line"]) if v.get("sink_file") else entry
    return entry, sink


def score(report, truth):
    """Match findings to planted flaws.

    A finding has its own location and, when it says, the place its flow starts. Against a flaw:
      3  the flow starts in the flaw's entry function and the finding sits in its sink function
         (the whole path is known);
      2  the finding, or the start of its flow, is in the entry function;
      1  the finding is only in the sink function (a helper several routes may share).
    Each finding counts for the flaw it matches best. A finding that matches none is a false
    alarm, on a look-alike when it or its flow start is in a protected function; a flow that
    starts in a protected function is always a false alarm, wherever it ends. Evidence lines
    alone never count. Returns ({flaw id: best finding or None}, [(finding, where)], {flaw id: level}).
    """
    vulns, safe = truth["vulnerabilities"], truth["safe"]
    hit = {v["id"]: None for v in vulns}
    level = {v["id"]: 0 for v in vulns}
    false_alarms = []
    for f in report["findings"]:
        lo, hi = sorted((f["line"], f.get("end_line") or f["line"]))
        own = (f["file"], lo, hi)
        start = (f["flow_file"], f["flow_line"], f["flow_line"]) if f.get("flow_file") and f.get("flow_line") else None
        protected = next((x for x in safe if _inside(start, (x["file"], x["start_line"], x["end_line"]))), None)
        best, best_q = None, 0
        for v in vulns if protected is None else ():
            entry, sink = _spans(v)
            if _inside(own, sink) and (_inside(start, entry) or (start is None and entry == sink)):
                q = 3
            elif _inside(own, entry) or _inside(start, entry):
                q = 2
            elif _inside(own, sink):
                q = 1
            else:
                q = 0
            if q > best_q:
                best, best_q = v, q
        if best is None:
            where = "elsewhere"
            for s in safe:
                span = (s["file"], s["start_line"], s["end_line"])
                if _inside(own, span) or _inside(start, span):
                    where = "look-alike " + s["function"]
            false_alarms.append((f, where))
        elif best_q > level[best["id"]]:
            hit[best["id"]], level[best["id"]] = f, best_q
    return hit, false_alarms, level


def main(results, apps):
    results, apps = Path(results), Path(apps)
    tot = dict(apps=0, vulns=0, found=0, full=0, cwe_ok=0, fa=0, fa_lookalike=0, errors=0, calls=0, ptok=0, ctok=0, secs=0.0, safe=0)
    rows = []
    for app in sorted(p for p in apps.iterdir() if (p / "GROUND_TRUTH.json").exists()):
        truth = json.loads((app / "GROUND_TRUTH.json").read_text())
        try:
            report, note = json.loads((results / f"{app.name}.json").read_text()), ""
        except (OSError, ValueError):
            report, note = {"findings": []}, "(no report) "
        hit, fas, level = score(report, truth)
        tot["full"] += sum(1 for q in level.values() if q == 3)
        found = sum(1 for v in hit.values() if v)
        cwe_ok = sum(1 for v in truth["vulnerabilities"] if hit[v["id"]] and hit[v["id"]].get("cwe") == v["cwe"])
        look = sum(1 for _, w in fas if w.startswith("look-alike"))
        flagged = len({w for _, w in fas if w.startswith("look-alike")})
        st = report.get("stats", {})
        tot["apps"] += 1; tot["vulns"] += len(hit); tot["found"] += found; tot["cwe_ok"] += cwe_ok
        tot["fa"] += len(fas); tot["fa_lookalike"] += flagged; tot["errors"] += len(report.get("errors", []))
        tot["calls"] += st.get("llm_calls", 0); tot["ptok"] += st.get("prompt_tokens", 0); tot["ctok"] += st.get("completion_tokens", 0)
        tot["secs"] += st.get("seconds", 0); tot["safe"] += len(truth["safe"])
        missed = ",".join(v["cwe"].replace("CWE-", "") for v in truth["vulnerabilities"] if not hit[v["id"]])
        rows.append(f"{app.name:<22} {note}found {found}/{len(hit)}  false alarms {len(fas)} ({look} on look-alikes)  errors {len(report.get('errors', []))}  missed CWE: {missed or '-'}")
    print("\n".join(rows))
    if tot["apps"]:
        reported = tot["found"] + tot["fa"]
        print(f"TOTAL {tot['apps']} apps: found {tot['found']}/{tot['vulns']} ({100*tot['found']/tot['vulns']:.0f}%, {ci(tot['found'], tot['vulns'])}), with the whole path {tot['full']}, right CWE on {tot['cwe_ok']}, "
              f"false alarms {tot['fa']} ({tot['fa_lookalike']} of {tot['safe']} look-alikes flagged), "
              f"precision {100*tot['found']/reported if reported else 0:.0f}% ({ci(tot['found'], reported)}), errors {tot['errors']}")
        print(f"      calls {tot['calls']}, tokens in/out {tot['ptok']}/{tot['ctok']}, {tot['secs']/60:.1f} min")
        print("      one run; a change that stays inside these intervals is noise, not signal")

if __name__ == "__main__":
    main(*sys.argv[1:3])
