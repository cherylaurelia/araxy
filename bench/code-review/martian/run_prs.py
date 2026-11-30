"""Run `araxy pr` on the prepared benchmark PRs. usage: run_prs.py RUN_TAG [dev|test|all] [-- extra araxy args]
PRs in the same repository run one after another (they share a checkout); repositories run side by side.
The Araxy source is copied into the run folder first, so the code can change while a run is going."""
import fcntl, json, os, shutil, subprocess, sys, threading
from pathlib import Path
M = Path(__file__).parent
sys.path.insert(0, str(M))
from judge import golden, key_of  # noqa: E402

tag, which = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "all")
extra = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
run = M / "runs" / tag; run.mkdir(parents=True, exist_ok=True)
src = run / "src"
if not src.exists():
    shutil.copytree(os.environ.get("ARAXY_SRC", str(M.resolve().parents[2] / "src")), src, ignore=shutil.ignore_patterns("__pycache__"))
manifest = json.loads((M / "manifest.json").read_text())
gold = golden()
jobs = {}
for url, m in manifest.items():
    key = key_of(url)
    if not m.get("ok") or key not in gold: continue
    if which == "dev" and not gold[key]["dev"] or which == "test" and gold[key]["dev"]: continue
    if os.environ.get("PR_ONLY") and key not in os.environ["PR_ONLY"].split(","): continue
    if (run / f"{key}.json").exists() and (run / f"{key}.json").stat().st_size > 0: continue
    jobs.setdefault(m["dir"], []).append((key, m))
env = dict(os.environ, PYTHONPATH=str(src), PYTHONDONTWRITEBYTECODE="1")
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false", "-c", "gc.auto=0"]
lock = threading.Lock()
def work(d, items):
    lock = open(Path(d).parent / (Path(d).name + ".lock"), "w")
    for key, m in items:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            review(d, key, m)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
def review(d, key, m):
    if True:
        subprocess.run(GIT + ["checkout", "-q", "-f", m["head"]], cwd=d, capture_output=True, timeout=900)
        subprocess.run(GIT + ["clean", "-qfdx"], cwd=d, capture_output=True, timeout=900)
        cmd = [os.environ.get("ARAXY_PYTHON", sys.executable), "-c", "import sys; from araxy.cli import main; sys.exit(main())",
               "pr", d, "--base", m["base"], "--head", m["head"], "--format", "json", "--output", str(run / f"{key}.json"),
               "--trace", str(run / f"{key}.trace"), "--fail-on", "never", "-q", "--max-calls", "1500", *extra,
               *(["--about", m.get("title", "")] if os.environ.get("PR_ABOUT") == "1" and m.get("title") else [])]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=3600)
        (run / f"{key}.log").write_text(p.stderr[-4000:])
        with lock:
            try:
                st = json.loads((run / f"{key}.json").read_text())["stats"]; n = len(json.loads((run / f"{key}.json").read_text())["findings"])
                print(f"{key:<26} exit {p.returncode} findings {n} units {st.get('units')} calls {st.get('llm_calls')} tokens {st.get('prompt_tokens')}/{st.get('completion_tokens')} {st.get('seconds')}s", flush=True)
            except Exception as exc:  # noqa: BLE001
                print(f"{key:<26} exit {p.returncode} NO REPORT: {p.stderr.strip()[-300:]}", flush=True)
threads = [threading.Thread(target=work, args=(d, items)) for d, items in jobs.items()]
for t in threads: t.start()
for t in threads: t.join()
