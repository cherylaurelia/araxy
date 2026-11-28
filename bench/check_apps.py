"""Check benchmark answer keys against their files. usage: python3 bench/check_apps.py bench/apps/*/
Prints problems; exit 1 if any app has one."""
import json, re, sys
from pathlib import Path

HINTS = re.compile(r"unsafe|(?<!markup)(?<!html_)(?<!url)safe(?!_load|_join|Load)|vuln|insecure|sanitiz|sanitis|exploit|attack|todo", re.I)
SOURCE_EXT = {".py", ".js", ".ts", ".go", ".java", ".kt", ".php", ".rb", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".rs"}

def check(app: Path) -> list[str]:
    bad: list[str] = []
    gt_path = app / "GROUND_TRUTH.json"
    if not gt_path.exists():
        return ["no GROUND_TRUTH.json"]
    try:
        gt = json.loads(gt_path.read_text())
    except ValueError as exc:
        return [f"answer key is not JSON: {exc}"]
    everything = [p for p in app.rglob("*") if p.is_file()]
    files = {str(p.relative_to(app)): p.read_text().split("\n") for p in everything if p.suffix in SOURCE_EXT}
    extra = [str(p.relative_to(app)) for p in everything if p.name != "GROUND_TRUTH.json" and p.suffix not in SOURCE_EXT]
    if extra:
        bad.append(f"unexpected files: {extra}")
    total = sum(len(v) for v in files.values())
    if not 2 <= len(files) <= 3:
        bad.append(f"{len(files)} source files")
    if not 60 <= total <= 190:
        bad.append(f"{total} lines in total")
    vulns, safe = gt.get("vulnerabilities", []), gt.get("safe", [])
    if len(vulns) != 5:
        bad.append(f"{len(vulns)} vulnerabilities listed")
    if len(safe) < 3:
        bad.append(f"{len(safe)} safe look-alikes listed")
    if sum(1 for v in vulns if v.get("sink_file")) != 1:
        bad.append("not exactly one cross-file flaw")

    def span(label, file, lo, hi, fn):
        rows = files.get(file)
        if rows is None:
            bad.append(f"{label}: file {file!r} missing"); return None
        if not (isinstance(lo, int) and isinstance(hi, int) and 1 <= lo <= hi <= len(rows)):
            bad.append(f"{label}: bad lines {lo}-{hi}"); return None
        short = str(fn).split(".")[-1].split("::")[-1].split("#")[-1]
        if not any(short in rows[i] for i in range(lo - 1, min(lo + 3, hi))):
            bad.append(f"{label}: {fn!r} is not named at lines {lo}-{lo+3} of {file}")
        return rows[lo - 1:hi]

    def quoted(label, what, quote, rows):
        if rows is None:
            return
        if not isinstance(quote, str) or not quote.strip():
            bad.append(f"{label}: no {what} quote"); return
        if not any(r.strip() == quote.strip() for r in rows):
            bad.append(f"{label}: {what} quote is not a line of the function: {quote[:70]!r}")

    for v in vulns:
        label = v.get("id", "?")
        if not re.fullmatch(r"CWE-\d+", str(v.get("cwe", ""))):
            bad.append(f"{label}: cwe {v.get('cwe')!r}")
        rows = span(label, v.get("file"), v.get("start_line"), v.get("end_line"), v.get("function"))
        quoted(label, "source", v.get("source"), rows)
        if v.get("sink_file"):
            rows = span(label + " (helper)", v["sink_file"], v.get("sink_start_line"), v.get("sink_end_line"), v.get("sink_function"))
        quoted(label, "sink", v.get("sink"), rows)
    for s in safe:
        label = "safe " + str(s.get("function"))
        rows = span(label, s.get("file"), s.get("start_line"), s.get("end_line"), s.get("function"))
        quoted(label, "blocker", s.get("blocker"), rows)
    for name, rows in files.items():
        for i, row in enumerate(rows[1:], 2):
            m = HINTS.search(row)
            if m:
                bad.append(f"hint word {m.group(0)!r} at {name}:{i}: {row.strip()[:70]}")
    return bad

failed = 0
for arg in sys.argv[1:]:
    problems = check(Path(arg))
    failed += bool(problems)
    print(f"{'FAIL' if problems else 'ok  '} {Path(arg).name}")
    for p in problems:
        print("     - " + p)
sys.exit(1 if failed else 0)
