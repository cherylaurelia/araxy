# Benchmark

Twenty small apps with planted flaws, a runner and a scorer. See the main README for how to run it.

| Folder | What it is |
| ------ | ---------- |
| `apps/<name>/` | 2 or 3 source files (100 to 140 lines in all) and `GROUND_TRUTH.json` |
| `run.sh` | Scans every app with the configured model and writes `results/<tag>/` |
| `score.py` | Scores a results folder against the answer keys |
| `check_apps.py` | Checks that every answer key's line numbers and quoted lines match the files |

Each app has 5 planted flaws, one function each, one of which crosses files; 4 safe look-alikes;
and no name or comment that hints which is which. Across the set: 100 flaws in 21 weakness
classes (path traversal 17, OS command injection 16, SQL injection 14, open redirect 9,
cross-site scripting 8, server-side request forgery 8, and others), and 80 look-alikes.

## Results

| Date | Model | Judge | Found | False alarms | Look-alikes flagged | Precision | Tokens in / out |
| ---- | ----- | ----- | ----- | ------------ | ------------------- | --------- | --------------- |
| 2026-11-28 | `qwen2.5-coder:7b` (local, Ollama) | same | 72 / 100 | 33 | 32 / 80 | 69% | 1.55M / 0.12M |

What the first run showed:

- The 7B model finds most single-function injection flaws: path traversal 14 of 17, command
  injection 13 of 16, SQL injection 12 of 14. Cross-file flaws: 15 of 20.
- It misses memory-safety flaws that arrive through file contents or sizes (integer overflow 0 of
  2, out-of-bounds read 0 of 1), XML external entities (0 of 2) and half the open redirects. Most
  of those are lost at the first step: the entry point is never listed.
- As a judge it barely filters. The sceptic confirmed 179 of 192 leads, and 32 of the 80 safe
  look-alikes were reported as flaws.
- 1 of 850 model replies was unusable.

## Limits

- The apps were written for this benchmark by language models, to a brief. They are cleaner and
  shorter than real code, and each flaw is the textbook form of its weakness.
- Scores say how a model does on this set. They are not a prediction for real repositories.
- The prompts were tuned on `tests/fixtures/vulnapp` and `tests/fixtures/shopapi`, not on these
  apps. Keep it that way: tune on fixtures, measure here.
