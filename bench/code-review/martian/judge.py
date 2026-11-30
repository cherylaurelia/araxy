"""Score Araxy's findings on the Martian offline benchmark the way Martian's step 3 does.

For each PR: every (golden comment, candidate) pair goes to the judge with Martian's own prompt and
system message at temperature 0. A golden comment matched by any candidate is a true positive; a
candidate that matches no golden comment is a false positive. Profiles follow the dashboard:
strict / core / all by golden category; a match on an out-of-profile golden is neither rewarded
nor penalised. Judge answers are cached on disk by (model, golden, candidate).

usage: judge.py RUN_DIR [--judge MODEL] [--only dev|test|all]
RUN_DIR holds <pr-key>.json reports from `araxy pr --format json`.
"""
import hashlib, json, os, ssl, sys, threading, time, urllib.request, glob
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

M = Path(__file__).parent
JUDGE_PROMPT = """You are evaluating AI code review tools.
Determine if the candidate issue matches the golden (expected) comment.

Golden Comment (the issue we're looking for):
{golden_comment}

Candidate Issue (from the tool's review):
{candidate}

Instructions:
- Determine if the candidate identifies the SAME underlying issue as the golden comment
- Accept semantic matches - different wording is fine if it's the same problem
- Focus on whether they point to the same bug, concern, or code issue

Respond with ONLY a JSON object:
{{"reasoning": "brief explanation", "match": true/false, "confidence": 0.0-1.0}}"""
SYSTEM = "You are a precise code review evaluator. Always respond with valid JSON."
PROFILES = {
    "strict": {"bug", "security", "concurrency", "data", "api"},
    "core": {"bug", "security", "concurrency", "data", "api", "perf", "test_gap", "doc_defect"},
    "all": {"bug", "security", "concurrency", "data", "api", "perf", "test_gap", "doc_defect", "style", "speculative"},
}

def key_of(url):
    owner, repo, _, num = url.split("github.com/")[1].split("/")
    return f"{repo}-{num}"

def golden():
    out = {}
    for f in sorted(glob.glob(str(M / "data/offline/golden_comments/*.json"))):
        prs = json.load(open(f))
        for i, pr in enumerate(prs):
            out[key_of(pr["url"])] = {"url": pr["url"], "comments": pr["comments"], "dev": i < 2, "repo": Path(f).stem}
    return out

SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TOP = int(os.environ.get("JUDGE_TOP", "0"))  # keep only the N strongest comments per PR (0 = all)
MINCONF = float(os.environ.get("JUDGE_MINCONF", "0"))


def candidates_of(report):
    """One candidate per finding, as a review comment body; strongest first when a cap is set."""
    out = []
    findings = [f for f in report.get("findings", []) if f.get("confidence", 0) >= MINCONF]
    findings.sort(key=lambda f: (SEV.get(f.get("severity"), 5), -f.get("confidence", 0)))
    if TOP:
        findings = findings[:TOP]
    for f in findings:
        parts = [f.get("title", "").strip().rstrip(".") + ".", f.get("description", "").strip()]
        text = " ".join(p for p in parts if p and p != ".")
        if text:
            out.append(f"`{f.get('file')}` line {f.get('line')}: {text}")
    return out

class Judge:
    def __init__(self, model):
        self.model = model
        self.key = os.environ.get("ARAXY_API_KEY", "")
        self.cache_path = M / "judge-cache" / (model.replace("/", "_") + ".jsonl")
        self.cache_path.parent.mkdir(exist_ok=True)
        self.cache = {}
        if self.cache_path.exists():
            for line in self.cache_path.read_text().splitlines():
                r = json.loads(line); self.cache[r["k"]] = r["v"]
        self.lock = threading.Lock()
        self.ctx = ssl.create_default_context()
        if ssl.get_default_verify_paths().cafile is None:
            self.ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
        self.calls = 0; self.tokens = [0, 0]

    def match(self, golden_comment, candidate):
        k = hashlib.sha256((golden_comment + "\x00" + candidate).encode()).hexdigest()
        with self.lock:
            if k in self.cache:
                return self.cache[k]
        if self.model.startswith("cc:"):
            return self._match_claude_code(k, golden_comment, candidate)
        body = json.dumps({"model": self.model, "temperature": 0.0, "max_tokens": 1000,
                           "messages": [{"role": "system", "content": SYSTEM},
                                        {"role": "user", "content": JUDGE_PROMPT.format(golden_comment=golden_comment, candidate=candidate)}]}).encode()
        result = {"error": "max retries"}
        for attempt in range(5):
            try:
                req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", data=body, method="POST",
                                             headers={"Authorization": "Bearer " + self.key, "Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=60, context=self.ctx) as resp:
                    doc = json.loads(resp.read())
                content = (doc["choices"][0]["message"]["content"] or "").strip()
                if content.startswith("```"):
                    content = content.split("```")[1]
                    if content.startswith("json"):
                        content = content[4:]
                    content = content.strip()
                a, b = content.find("{"), content.rfind("}")
                result = json.loads(content[a:b + 1] if a >= 0 and b > a else content)
                u = doc.get("usage") or {}
                with self.lock:
                    self.calls += 1; self.tokens[0] += u.get("prompt_tokens", 0); self.tokens[1] += u.get("completion_tokens", 0)
                break
            except Exception as exc:  # noqa: BLE001
                result = {"error": f"{type(exc).__name__}: {str(exc)[:120]}"}
                time.sleep(min(2 ** attempt * 2, 30))
        if "error" not in result:
            with self.lock:
                self.cache[k] = result
                with open(self.cache_path, "a") as fh:
                    fh.write(json.dumps({"k": k, "v": result}) + "\n")
        return result

    def _match_claude_code(self, k, golden_comment, candidate):
        import subprocess, tempfile
        cmd = ["claude", "-p", "--model", self.model[3:], "--setting-sources", "", "--strict-mcp-config",
               "--disable-slash-commands", "--exclude-dynamic-system-prompt-sections", "--no-session-persistence",
               "--system-prompt", SYSTEM, "--tools", "", "--output-format", "json"]
        env = dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
        result = {"error": "max retries"}
        for attempt in range(4):
            try:
                with tempfile.TemporaryDirectory() as cwd:
                    p = subprocess.run(cmd, input=JUDGE_PROMPT.format(golden_comment=golden_comment, candidate=candidate),
                                       capture_output=True, text=True, timeout=300, cwd=cwd, env=env)
                doc = json.loads(p.stdout)
                if doc.get("is_error"):
                    raise RuntimeError(str(doc.get("result"))[:120])
                content = (doc.get("result") or "").strip()
                a, b = content.find("{"), content.rfind("}")
                result = json.loads(content[a:b + 1] if a >= 0 and b > a else content)
                u = doc.get("usage") or {}
                with self.lock:
                    self.calls += 1; self.tokens[1] += u.get("output_tokens", 0)
                    self.tokens[0] += u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0)
                break
            except Exception as exc:  # noqa: BLE001
                result = {"error": f"{type(exc).__name__}: {str(exc)[:120]}"}
                time.sleep(min(2 ** attempt * 3, 30))
        if "error" not in result:
            with self.lock:
                self.cache[k] = result
                with open(self.cache_path, "a") as fh:
                    fh.write(json.dumps({"k": k, "v": result}) + "\n")
        return result

def evaluate(judge, goldens, cands, pool):
    pairs = [(g, c) for g in goldens for c in cands]
    results = list(pool.map(lambda p: judge.match(p[0]["comment"], p[1]), pairs))
    g_match = {g["comment"]: None for g in goldens}
    c_match = dict.fromkeys(cands, False)
    errors = 0
    for (g, c), r in zip(pairs, results):
        if r.get("error"):
            errors += 1; continue
        if not r.get("match"):
            continue
        c_match[c] = True
        conf = r.get("confidence", 0)
        if g_match[g["comment"]] is None or conf > g_match[g["comment"]][0]:
            g_match[g["comment"]] = (conf, c)
    return g_match, c_match, errors

def main():
    run = Path(sys.argv[1])
    model = sys.argv[sys.argv.index("--judge") + 1] if "--judge" in sys.argv else "anthropic/claude-opus-4.5"
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else "all"
    gold = golden()
    judge = Judge(model)
    rows = {}
    with ThreadPoolExecutor(max_workers=12) as pool:
        for key, g in gold.items():
            if only == "dev" and not g["dev"] or only == "test" and g["dev"]:
                continue
            rp = run / f"{key}.json"
            if not rp.exists():
                continue
            cands = candidates_of(json.loads(rp.read_text()))
            g_match, c_match, errors = evaluate(judge, g["comments"], cands, pool) if cands else ({c["comment"]: None for c in g["comments"]}, {}, 0)
            rows[key] = {"gold": g, "g_match": g_match, "c_match": c_match, "errors": errors, "cands": cands}
    detail = {}
    def totals(keys, profile):
        cats = PROFILES[profile]; tp = fp = n = 0
        for key in keys:
            r = rows[key]
            for gc in r["gold"]["comments"]:
                if gc["category"] in cats:
                    n += 1; tp += r["g_match"][gc["comment"]] is not None
            fp += sum(1 for m in r["c_match"].values() if not m)
        p = tp / (tp + fp) if tp + fp else 0.0; rec = tp / n if n else 0.0
        f1 = 2 * p * rec / (p + rec) if p + rec else 0.0
        return {"tp": tp, "fp": fp, "golden": n, "precision": round(100 * p, 1), "recall": round(100 * rec, 1), "f1": round(100 * f1, 1)}
    groups = {"all": list(rows), "dev": [k for k in rows if rows[k]["gold"]["dev"]], "held-out": [k for k in rows if not rows[k]["gold"]["dev"]]}
    for key, r in rows.items():
        hit = sum(1 for v in r["g_match"].values() if v is not None)
        print(f"{key:<26} golden {len(r['g_match'])} matched {hit}  comments {len(r['cands'])} unmatched {sum(1 for m in r['c_match'].values() if not m)}  judge errors {r['errors']}")
        detail[key] = {"matched": [g for g, v in r["g_match"].items() if v], "missed": [g for g, v in r["g_match"].items() if not v],
                       "false_positives": [c for c, m in r["c_match"].items() if not m], "true_candidates": [c for c, m in r["c_match"].items() if m]}
    summary = {}
    for name, keys in groups.items():
        if keys:
            summary[name] = {p: totals(keys, p) for p in PROFILES}
            c = summary[name]["core"]
            print(f"{name:<9} ({len(keys)} PRs) core: precision {c['precision']} recall {c['recall']} F1 {c['f1']}  (tp {c['tp']}, fp {c['fp']}, golden {c['golden']})")
    print(f"judge {model}: {judge.calls} new calls, tokens {judge.tokens[0]}/{judge.tokens[1]}")
    (run / f"SCORE-{model.replace('/', '_')}.json").write_text(json.dumps({"summary": summary, "detail": detail}, indent=1))

if __name__ == "__main__":
    main()
