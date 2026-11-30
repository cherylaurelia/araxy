"""Where golden issues are lost in the bug review: never suspected, refuted by the checker, or cut by the cap.
usage: funnel.py RUN_DIR [--judge MODEL]  (dev PRs only, core profile)"""
import json, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import judge as J

run = Path(sys.argv[1]); model = sys.argv[sys.argv.index("--judge") + 1] if "--judge" in sys.argv else "anthropic/claude-haiku-5.5"
gold = J.golden(); jd = J.Judge(model); cats = J.PROFILES["core"]
tot = dict(golden=0, suspected=0, confirmed=0, top5=0, suspects=0)
with ThreadPoolExecutor(max_workers=12) as pool:
    for key, g in gold.items():
        if not g["dev"] or not (run / f"{key}.json").exists(): continue
        gs = [c for c in g["comments"] if c["category"] in cats]
        sus = []
        for line in open(run / f"{key}.trace"):
            d = json.loads(line)
            if d["kind"] == "suspects":
                for s in d["suspects"]:
                    sus.append(f"`{s['unit_id'].rsplit(':', 1)[0]}` line {s['line']}: {s['claim']} {s.get('reason', '')}".strip())
        rep = json.loads((run / f"{key}.json").read_text())
        J.TOP = 0; allc = J.candidates_of(rep); J.TOP = 5; top = J.candidates_of(rep)
        row = {}
        for name, cands in (("suspected", sus), ("confirmed", allc), ("top5", top)):
            gm, _, _ = J.evaluate(jd, gs, cands, pool) if cands and gs else ({c["comment"]: None for c in gs}, {}, 0)
            row[name] = sum(1 for v in gm.values() if v)
            tot[name] += row[name]
        tot["golden"] += len(gs); tot["suspects"] += len(sus)
        print(f"{key:<24} golden {len(gs)}  suspects {len(sus):>3} catch {row['suspected']}  confirmed {len(allc):>2} catch {row['confirmed']}  top5 catch {row['top5']}")
print(f"TOTAL golden {tot['golden']}: suspected {tot['suspected']} ({tot['suspects']} suspects), confirmed {tot['confirmed']}, top5 {tot['top5']}")
print(f"judge calls {jd.calls}")
