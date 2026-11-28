# Benchmark

Twenty small apps with planted flaws, a runner and a scorer. See the main README for how to run it.

| Folder | What it is |
| ------ | ---------- |
| `apps/<name>/` | 2 or 3 source files (100 to 140 lines in all) and `GROUND_TRUTH.json` |
| `run.sh` | Scans every app with the configured model and writes `results/<tag>/` |
| `chains/<name>/` | 3 or 4 source files (about 200 lines in all) with flaws on long paths, and `GROUND_TRUTH.json` |
| `score.py` | Scores a results folder against the answer keys |
| `check_apps.py`, `check_chains.py` | Check that every answer key's line numbers and quoted lines match the files |

Each app has 5 planted flaws, one function each, one of which crosses files; 4 safe look-alikes;
and no name or comment that hints which is which. Across the set: 100 flaws in 21 weakness
classes (path traversal 17, OS command injection 16, SQL injection 14, open redirect 9,
cross-site scripting 8, server-side request forgery 8, and others), and 80 look-alikes.

## Results

All rows use the same scoring rule (see below). "Graph" and "line" are the two security engines.
Hosted runs used `inclusionai/ling-3.0-flash` with thinking off for every step except the judge,
and `anthropic/claude-haiku-5.5` as the judge, through OpenRouter.

### `bench/apps`: 100 planted flaws, 80 protected look-alikes

| Date | Engine | Models | Found | False alarms | Look-alikes flagged | Tokens in / out |
| ---- | ------ | ------ | ----- | ------------ | ------------------- | --------------- |
| 2026-11-28 | graph | Ling 3.0 Flash + Haiku 5.5 judge, run 1 | 95 / 100 | 1 | 1 / 80 | 0.86M / 0.36M |
| 2026-11-28 | graph | same, run 2 | 93 / 100 | 3 | 3 / 80 | |
| 2026-11-28 | graph | same, run 3 | 98 / 100 | 2 | 1 / 80 | |
| 2026-11-28 | graph | same, run 4 (after the store change below) | 93 / 100 | 2 | 2 / 80 | 0.86M / 0.35M |
| 2026-11-28 | line | Ling 3.0 Flash + Haiku 5.5 judge | 76 / 100 | 25 | 19 / 80 | 3.13M / 0.39M |
| 2026-11-28 | line | `qwen2.5-coder:7b` (local, Ollama), no separate judge | 72 / 100 | 38 | 37 / 80 | 1.55M / 0.12M |

- Five apps (`cpp-imgtool`, `py-cli-backup`, `go-fileserver`, `java-spring-orders`,
  `ts-nest-inventory`) were used to develop the graph engine: their traces were read and prompts
  changed in response. On the other 15, graph run 1 found 72 of 75 with no false alarm.
- Graph run 1 is not clean: two bug fixes to the engine landed while its last apps were running.
  Runs 2 and 3 used a frozen copy of the code.
- The graph engine reads each unit once and then works on chains, so it sends about a quarter of
  the line engine's input tokens.
- The local 7B model as its own judge confirmed 179 of 192 leads; it barely filters. A separate,
  stronger judge is what removes most false alarms, in either engine.

### `bench/chains`: 24 flaws on long paths, 18 protected paths

Six apps written for this purpose by agents that were told not to look at the scanner's code.
Every flaw is a path of at least three functions across at least two files; one flaw per app is
second-order (the input is stored by one entry point and used by another).

| Date | Engine | Models | Found | With the whole path | False alarms | Protected paths flagged |
| ---- | ------ | ------ | ----- | ------------------- | ------------ | ----------------------- |
| 2026-11-28 | graph | Ling 3.0 Flash + Haiku 5.5 judge, run A | 20 / 24 | 11 | 1 | 1 / 18 |
| 2026-11-28 | graph | same, run B | 21 / 24 | 16 | 2 | 2 / 18 |
| 2026-11-28 | graph | Haiku 5.5 for every step | 16 / 24 | 10 | 3 | 2 / 18 |
| 2026-11-28 | line | Ling 3.0 Flash + Haiku 5.5 judge | 22 / 24 | 0 | 20 | 0 / 18 |

- The line engine reports the dangerous line in 22 cases but never knows the route to it, and 20
  of its reports are false alarms. The graph engine names the route from entry point to
  dangerous line for about half the flaws, with one or two false alarms.
- Second-order flaws (six of the 24) are the graph engine's weakest area: it found 4 and 3 of
  them in the two runs, and traced the whole path for 1 and 2. Before the fact agent was taught
  what a store is, it found 1 of 6.
- `py-job-runner` was used to develop that change; the other five apps were not looked at.
- The cheap model writes better facts than Haiku 5.5 does on this set; a stronger model is worth
  its price only as the judge.

### How a finding is scored

A finding has its own location and, when it says, the place its flow starts.

- It counts for a planted flaw when it sits in the flaw's sink function, or when it or the start
  of its flow sits in the flaw's entry function. "With the whole path" means both: the flow
  starts in the entry function and the finding sits in the sink function.
- A flow that starts in a protected function is a false alarm wherever it ends, so a helper that
  a flawed route and a protected route share cannot hide a wrong report.
- Evidence lines alone never count. Several findings on one flaw count once.

## Limits

- The apps were written for this benchmark by language models, to a brief. They are cleaner and
  shorter than real code, and each flaw is the textbook form of its weakness.
- Scores say how a model does on this set. They are not a prediction for real repositories.
- Tune on `tests/fixtures` and on the five development apps named above; measure on the rest.
- One model pair was tried in each row. Other models will score differently.
- Results move between runs of the same configuration (93 to 98 found for the graph engine).
