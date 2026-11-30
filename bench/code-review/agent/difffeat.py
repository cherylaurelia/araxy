"""Code-computed features of a finding's location: is its file in the diff, and how close is it to an added line.
usage (module): from difffeat import location; location(key, file, line) -> (in_diff_file, distance_to_added_line)"""
import re
from functools import lru_cache
from pathlib import Path
SNAP = Path(__file__).parent / "snap"

@lru_cache(maxsize=None)
def added_lines(key):
    out, cur, ln = {}, None, 0
    for row in (SNAP / key / "repo" / ".araxy-pr" / "diff.patch").read_text(errors="replace").splitlines():
        if row.startswith("+++ "):
            cur = row[6:] if row.startswith("+++ b/") else None
            if cur is not None: out.setdefault(cur, set())
        elif row.startswith("@@"):
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", row); ln = int(m.group(1)) if m else 0
        elif cur is not None and not row.startswith("\\"):
            if row.startswith("+"): out[cur].add(ln); ln += 1
            elif row.startswith("-"): pass
            else: ln += 1
    return out

def location(key, file, line):
    files = added_lines(key)
    f = (file or "").lstrip("./")
    if f not in files:
        return False, 9999
    lines = files[f]
    return True, min((abs(int(line or 0) - x) for x in lines), default=9999)
