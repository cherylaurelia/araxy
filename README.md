# Araxy

Araxy uses LLM agents to review code. `araxy scan` looks for security flaws in a repository, and
`araxy pr` reviews a pull request for security flaws or ordinary bugs. It only reads code: it
never runs the code it reviews, never contacts a live system, and never writes exploits.

Version 0.1.0, a personal project. It has been tested on synthetic apps and on Martian's Code
Review Bench, but not yet on a real codebase or a real CVE. There is no licence yet (see
`LICENSE-NOTE.md`).

## How it differs

Rule-based scanners such as Semgrep and CodeQL need a hand-written rule for each bug pattern,
language and framework. Many LLM reviewers ask one model to read a diff or file and report what
it sees. Araxy does neither:

- In the security engines, no model is trusted on its own word. A finding has to quote the
  lines that make it true, and plain string matching checks each quote against the file. A quote
  the model invented can't produce a finding.
- Cross-file flaws are put together by code. In the claim graph engine each agent sees one
  function and records small facts about where data comes from and goes. Ordinary code links
  those facts across calls, return values and stored data into a path from input to dangerous
  operation. No model has to hold the whole path in its head.
- Every security finding is argued against before it's reported. In the claim graph a defence
  agent must name the line it thinks blocks the attack, and a judge rules on each objection. The
  graph of facts, objections and rulings is saved, so you can see why something was reported or
  dismissed.
- Cheap models can do the work, because each step asks one narrow question. With Ling 3.0 Flash
  (a cheap hosted model) and Haiku 5.5 as judge, the claim graph found 93 to 98 of 100 planted
  flaws with 1 to 3 false alarms. The line engine, which looks at each function on its own, found
  76 with 25 false alarms using the same models.
- The same pipeline reads 15 languages with no per-language rules (12 are in the benchmark). It
  runs on any OpenAI-compatible endpoint, including a local model, so code can stay on your
  machine.
- The PR review score can be reproduced. It is on held-out data, the pipeline was frozen before
  testing, and the judge verdicts are committed, so anyone can recompute it.

## Results

### PR bug review (`araxy pr --engine agents`)

Scored on 29 held-out pull requests from [Martian's Code Review
Bench](https://github.com/withmartian/code-review-benchmark) (offline set, `core` profile, Claude
Opus 4.5 as judge). The other tools' rows use Martian's published per-PR results for the same 29
pull requests. Ranks are out of 22 tools, by F2 (the leaderboard metric).

| # | Tool | F2 | F1 | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| 1 | Augment | 70.0 | 66.3 | 61.1% | 72.6% |
| 2 | Qodo Extended | 66.5 | 66.7 | 67.0% | 66.3% |
| 3 | Cubic v2 | 65.3 | 65.3 | 65.3% | 65.3% |
| 4 | Araxy | 63.1 | 58.9 | 52.9% | 66.3% |
| 5 | Qodo v2 | 61.6 | 59.4 | 56.1% | 63.2% |
| 6 | GitHub Copilot v2 | 60.6 | 51.8 | 41.7% | 68.4% |
| 10 | CodeRabbit | 52.3 | 43.1 | 33.3% | 61.1% |
| 12 | Greptile v4.1 | 51.1 | 51.9 | 53.3% | 50.5% |
| 16 | Claude Code (CLI) | 45.3 | 45.3 | 45.3% | 45.3% |

How to read it:

- The other 21 PRs were used for tuning (20) or failed setup (1). The pipeline's prompts and
  weights were hashed before the 29 were run, and the 29 were judged once. Cross-validation on the
  tuning PRs predicted F1 59.9.
- It is one run. The 95% bootstrap range for F1 is 49 to 68. Araxy beats Greptile v4.1 in 90% of
  paired resamples and loses to each of the top three in 91 to 96%.
- The judge is this repo's harness with Martian's prompt and model, not Martian's own pipeline.
  Araxy is not on the public leaderboard, which needs real public usage.
- The tuning PRs come from the same five repositories as the 29.
- A review costs about $3.50 of Claude usage.
- To check the numbers without calling a model, see [`bench/code-review`](bench/code-review/).
  The score comes from that research harness. The packaged engine uses the same prompts and
  weights, but has only been run end to end on one PR.

The older two-step review (`--review bugs --strong`), on 10 other held-out PRs: Claude Mythos 5.2
scored F1 43.3 (about $4.90 per PR) and GLM 5.3 scored F1 40.6 (about $0.09 per PR). Runs of the
same setup varied by about 8 F1.

### Security scanning (synthetic apps)

`bench/apps` has 100 planted flaws and 80 safe look-alikes across 20 small apps in 12 languages.
With Ling 3.0 Flash for the steps and Haiku 5.5 as judge, the claim graph engine found 93 to 98
flaws with 1 to 3 false alarms over four runs. The line engine with the same models found 76, with
25 false alarms. On the 15 apps not used during development, the graph engine found 72 of 75 with
no false alarms. These apps are much easier than real code. Full tables, including the
deep-chain set `bench/chains`, are in [`bench/README.md`](bench/README.md).

## How it works

[ARAXY_ARCHITECTURE.md](ARAXY_ARCHITECTURE.md) has the full design.

- `--engine line` (default): each function goes through five small agents: entry points, data
  flow, a precise claim, a sceptic that must quote the lines making the attack work, and a
  write-up.
- `--engine graph`: agents record small data-flow facts per function, and plain code chains them
  across calls, return values and stored data. A defence agent then objects to each chain, and a
  judge rules on every objection. `--graph out.json` (or `.mmd` for Mermaid) saves the graph.
- `--review bugs` (PRs): a spotter lists what each changed unit may have broken, and a checker
  confirms or rejects each suspicion with quotes. `--strong` gives a capable model whole files
  plus callers and callees.
- `--engine agents` (PRs, Claude only): eight `claude -p` agents review a snapshot of the change,
  each with read-only file tools and its own focus (behaviour, contracts, security and so on).
  Opus 5.5 merges their comments into distinct defects, and Mythos 5.2 scores how much each
  matters. A small logistic model posts the defects with p ≥ 0.3.

Both security engines check every quoted line against the real file by string matching and drop
any claim whose quote isn't there. The idea behind the first three modes is that a cheap model
can answer one narrow question well but can't review a whole file on its own.

## Install

Needs Python 3.11 or later. There are no dependencies outside the standard library.

```sh
git clone https://github.com/kysuma/araxy.git && cd araxy
python -m venv .venv && .venv/bin/pip install -e .     # ".[dev]" adds pytest
```

## Configure

Araxy works with any OpenAI-compatible chat-completions server, hosted or local (vLLM, Ollama,
llama.cpp, LM Studio).

```sh
export ARAXY_BASE_URL=https://api.your-provider.example/v1   # or http://localhost:11434/v1 for Ollama
export ARAXY_MODEL=your-model-name
export ARAXY_API_KEY=...             # optional; only read from the environment
export ARAXY_JUDGE_MODEL=...         # optional stronger model for the judging step
```

A cheap model for most steps plus a stronger judge is usually the best trade.
`ARAXY_BASE_URL=claude-code:` sends every call through your local `claude` login instead. Code
under review goes to whatever endpoint you set, so use a local server for code that must stay on
your machine. Settings for specific providers (thinking, output headroom, a separate judge server)
are in [docs/USAGE.md](docs/USAGE.md#model-settings).

## Use

```sh
araxy scan . --engine graph                          # whole repository
araxy pr . --base origin/main                        # security review of a change
araxy pr . --base origin/main --review bugs --strong # bug review
araxy pr . --base origin/main --engine agents        # agent bug review (needs `claude`)
araxy scan . --dry-run                               # list files and a call budget, no model calls
```

Reports come in Markdown (the default), JSON or SARIF (`--format`). The exit code is 0 when clean,
1 for findings at or above `--fail-on` (default `high`), 2 for a usage error, and 3 when the run
hit errors or its budget. In `pr` mode the author of a change can't hide files from the review,
for example by marking them generated or binary. The full option list, file selection rules,
output fields and the `araxy bench` CVE case format are in [docs/USAGE.md](docs/USAGE.md).

## Use it responsibly

Only review code you own or are allowed to assess. Findings are model output that passed
automated checks, so have a person confirm each one before acting on it.

## Not built yet

- Runs on real codebases or real CVEs
- Testing running systems
- Fine-tuned models
- A hosted service
- Choosing a model for each step (only the judge can differ)
- Calls through tables or callbacks in the claim graph
- The agent review on models other than Claude
- A score from Martian's own evaluation pipeline

## Development

```sh
.venv/bin/pip install -e ".[dev]" && .venv/bin/python -m pytest
```

Tests use a scripted model and make no network calls. `docs/workflows/` has a CI workflow for
Python 3.11 and 3.13 (copy it to `.github/workflows/` to turn it on) and an example workflow that
runs `araxy pr` on another repository's pull requests. `docs/ARCHITECTURE.md` maps the modules.
