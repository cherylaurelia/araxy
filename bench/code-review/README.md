# Code Review Bench harness

The scripts behind the agent review's result in the main README
([PR bug review](../../README.md#pr-bug-review-araxy-pr---engine-agents)): F1 58.9 / F2 63.1 on 29 held-out
pull requests of [Martian's Code Review Bench](https://github.com/withmartian/code-review-benchmark)
(offline benchmark, `core` profile, Claude Opus 4.5 as the judge).

`araxy pr --engine agents` is the packaged form of this pipeline. Its prompts
(`src/araxy/lenses/`) and posting model (`src/araxy/agent_weights.json`) are byte-for-byte the
frozen ones here.

## Check the score without spending anything

```sh
cd bench/code-review
martian/fetch_data.sh                                        # answer key + per-tool results (MIT, pinned commit)
python3 -I martian/judge.py results/fresh-final --judge cc:claude-opus-4-5
python3 -I martian/compare.py results/fresh-final            # every tool on the same 29 pull requests
```

`results/fresh-final` holds the 29 reviews as they were posted. `martian/judge-cache/` holds every
judge verdict, so `judge.py` prints F1 58.9 with `0 new calls`. Deleting the cache makes it ask
the judge again through the `claude` command.

## Layout

| Path | What it is |
| --- | --- |
| `martian/prep.py` | Fetches the 50 benchmark pull requests and makes one local commit per pull request (`manifest.json`) |
| `martian/judge.py` | Martian's judge prompt; matches each known issue against each comment; `--judge cc:MODEL` runs the judge through the `claude` command |
| `martian/compare.py` | Ranks Martian's published per-pull-request results on the same pull requests as a run, with a paired bootstrap |
| `martian/run_prs.py`, `go.sh`, `score.sh`, `funnel.py` | Running and scoring the older `araxy pr --review bugs` modes through OpenRouter |
| `agent/agent_review.py` | One sealed `claude -p` agent per lens per pull request (head tree from `git archive`, Read/Grep/Glob only) |
| `agent/cluster.py` | Merges the lenses' comments into distinct defects (`--v2` keeps the best-written member) |
| `agent/rank.py` | Scores each defect's importance, three times per model |
| `agent/fit.py` | Logistic calibration of P(matches a known issue), leave-one-repository-out |
| `agent/apply.py` | Posts the defects at or above the threshold with a frozen model |
| `agent/final.sh` | The frozen pipeline on the 29 held-out pull requests |
| `agent/decision.tsv` | Every experiment, its before and after score, and whether it was kept |
| `agent/verify.py`, `fp_check.py`, `union.py`, `rules.py`, `feat.py`, `difffeat.py`, `post.py` | Experiments listed in `decision.tsv` |

The full run needs the benchmark repositories (`martian/prep.py`, about 2 GB) and a logged-in
`claude` command. The eight lenses on 29 pull requests used about $103 of Claude usage at list
price.

## Method

- **Split.** Of the 50 pull requests, 20 were used for every design and tuning decision: the 10
  marked `dev` in the answer key and 10 used earlier as a held-out check. One failed preparation (grafana-76186). The other 29 were
  reviewed and judged only at the end.
- **Frozen first.** Before the 29 were reviewed, the SHA-256 hashes of the scripts, prompts and
  posting model were written down. The first commit that added this directory holds the files
  unchanged, and their hashes match. The next commit only made paths relative.
- **Calibration.** `fit.py` predicted F1 59.9 on the 20 tuning pull requests with
  leave-one-repository-out cross-validation. The 29 held-out pull requests scored 58.9.
- **Judging.** The first judging pass ran into a usage limit, and 442 of 493 verdicts failed.
  `judge.py` counts a failed verdict as no match, so that pass read F1 6.5. It was rerun for the
  failed verdicts only, with no changes to the reviews, and finished with 0 errors.
- **Leak disclosed.** While counting known issues during setup, one held-out issue was printed
  (cal.com-11059: a missing `await` inside `forEach`). The generic phrase "missing awaits" was then
  dropped from the prompts. No frozen prompt mentions `await`.
- **Sandbox.** The agents ran in a copy of the head tree with no `.git` directory, and with Read,
  Grep and Glob only. A probe before the runs showed that reads of the answer key and the harness
  were denied.

## Limits

- One run on 29 pull requests: the 95% bootstrap range for F1 is about 49 to 68.
- This is this repository's judge harness with Martian's judge prompt and judge model, not
  Martian's full evaluation pipeline. Martian's leaderboard numbers are over all 50 pull requests.
- The 20 tuning pull requests come from the same five projects as the 29.
- `claude -p` cannot set the temperature, so the judge is not deterministic. Rerunning without
  the cache can move individual verdicts.
