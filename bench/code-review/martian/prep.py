"""Prepare the 50 benchmark pull requests as local commits Araxy can review.

For each PR: find the merge base (GitHub compare API), fetch that commit and the PR head with
depth 1, and make a local commit whose tree is the head's and whose only parent is the merge base.
`araxy pr --base MERGE_BASE --head THAT_COMMIT` then sees exactly the PR's change.
Writes manifest.json. Nothing from the repositories is executed.
usage: prep.py [substring-filter]
"""
import json, re, subprocess, sys, glob
from pathlib import Path
M = Path(__file__).parent
GOLD = sorted(glob.glob(str(M / "data/offline/golden_comments/*.json")))
ENV_GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false", "-c", "gc.auto=0"]

def run(args, cwd=None, check=True):
    p = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=1800)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:6])}...: {p.stderr.strip()[:300]}")
    return p.stdout.strip()

manifest_path = M / "manifest.json"
manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
flt = sys.argv[1] if len(sys.argv) > 1 else ""
for gf in GOLD:
    for pr in json.load(open(gf)):
        url = pr["url"]
        if flt and flt not in url:
            continue
        if url in manifest and manifest[url].get("ok"):
            continue
        owner, repo, num = re.match(r"https://github.com/([^/]+)/([^/]+)/pull/(\d+)", url).groups()
        try:
            meta = json.loads(run(["gh", "api", f"repos/{owner}/{repo}/pulls/{num}"]))
            base, head = meta["base"]["sha"], meta["head"]["sha"]
            cmp_ = json.loads(run(["gh", "api", f"repos/{owner}/{repo}/compare/{base}...{head}", "--jq", "{mb: .merge_base_commit.sha, files: [.files[].filename]}"]))
            mb = cmp_["mb"]
            d = M / "repos" / f"{owner}__{repo}"
            if not (d / ".git").exists():
                d.mkdir(parents=True, exist_ok=True)
                run(ENV_GIT + ["init", "-q"], cwd=d)
                run(ENV_GIT + ["remote", "add", "origin", f"https://github.com/{owner}/{repo}.git"], cwd=d)
            run(ENV_GIT + ["fetch", "-q", "--depth", "1", "--no-tags", "origin", mb, head], cwd=d)
            tree = run(ENV_GIT + ["rev-parse", f"{head}^{{tree}}"], cwd=d)
            synth = run(ENV_GIT + ["-c", "user.name=bench", "-c", "user.email=bench@localhost", "commit-tree", tree, "-p", mb, "-m", f"PR {num}"], cwd=d)
            run(ENV_GIT + ["update-ref", f"refs/bench/pr-{num}", synth], cwd=d)
            manifest[url] = {"ok": True, "dir": str(d), "base": mb, "head": synth, "num": int(num), "repo": f"{owner}/{repo}",
                             "files": cmp_["files"], "golden_file": Path(gf).name, "title": pr["pr_title"]}
            print("ok  ", url, len(cmp_["files"]), "files", flush=True)
        except Exception as exc:
            manifest[url] = {"ok": False, "error": str(exc)[:300]}
            print("FAIL", url, str(exc)[:200], flush=True)
        manifest_path.write_text(json.dumps(manifest, indent=1))
print(sum(1 for v in manifest.values() if v.get("ok")), "of", len(manifest), "prepared")
