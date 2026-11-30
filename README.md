# Araxy

Araxy reviews source code for security vulnerabilities, either a whole repository or only the
lines a pull request changed, and writes a report its owners can act on. It does the review with
a swarm of small, cheap language-model agents, each of which does one narrow step of the work.

Araxy only reads code. It never executes, imports or evaluates the code it reviews, never
contacts a running system, and never writes working exploits.

For how Araxy is built and why, read [ARAXY_ARCHITECTURE.md](ARAXY_ARCHITECTURE.md).

Status: version 0.1.0, early and under construction. It has been measured on two synthetic
benchmarks with local and hosted models (see [Benchmark](#benchmark)); it has not yet been tried
on real codebases or real CVEs.

## Two engines

Araxy has two ways of looking for security flaws. Both read code only, both are built from narrow
steps a small model can do, and both check every quoted line against the real file.

- **The line** (`--engine line`, the default): each piece of code goes down a line of five
  specialists that follow one input to one dangerous operation. Described in the next section.
- **The claim graph** (`--engine graph`): agents record small facts about each function, plain code
  links the facts across functions and files into attack paths, and a defence argues against each
  path before a judge rules. Described in [The claim graph](#the-claim-graph). On the benchmarks in
  this repository it finds more, raises far fewer false alarms and uses fewer tokens.

A third line of specialists reviews pull requests for ordinary defects, not only security flaws:
see [Reviewing a change for bugs](#reviewing-a-change-for-bugs). For the strongest bug review,
`araxy pr --engine agents` hands the change to eight Claude Code agents and a calibrated ranking
step: F1 58.9 / F2 63.1 on 29 held-out pull requests of Martian's Code Review Bench, 4th of 22 tools
on the same pull requests (see [Agent review](#agent-review---engine-agents)).

## How the swarm works

Each file is cut into units (usually one function, or a short run of small ones). Every unit goes
down a line of five specialists, and many units are processed at once:

1. **Surface** finds where attacker-controlled data enters the unit: HTTP handlers and their
   parameters, CLI arguments, environment, files and sockets read, deserialised messages, RPC
   arguments, and public functions reachable from outside the trust boundary. It does not judge
   whether anything is a bug.
2. **Tracer** follows one entry point's data to dangerous operations (command execution, query
   construction, file paths, deserialisation, buffer sizes and indexes, format strings, HTML
   output, redirects, outbound requests, crypto and auth decisions, templates, eval). It records
   every check on the way without deciding whether it is enough. When the data passes into a
   function defined elsewhere, it can name that function; Araxy looks up the definition and asks
   again with it in view.
3. **Hypothesis** turns one flow into a precise, falsifiable claim: a CWE id, the input an
   attacker sends (described in words), the impact, and the preconditions. It declines when the
   checks on the path plainly defeat the attack.
4. **Sceptic** tries to refute the claim. It confirms only when it can quote, verbatim, the exact
   lines that make the attack work; when it cannot tell, it says "uncertain".
5. **Reporter** writes up a confirmed flaw: severity, description, how it is triggered (in
   words, never a payload), and a concrete fix naming the function or check to change.

Between steps 4 and 5, every quote the sceptic gives is checked against the real file with plain
string matching. A hypothesis becomes a finding only if the sceptic confirms it with at least the
minimum confidence and at least one quote is found in the code. Invented code cannot become a
finding. Duplicate findings from overlapping units are then merged and ranked.

Why narrow steps: a small model does poorly when asked "find the vulnerabilities in this file",
but can answer one bounded question about one function and reply in a fixed JSON shape. Each
agent's reply is validated against a schema and re-asked when it is malformed, and the sceptic
step exists to throw out the false positives that small models produce.

## The claim graph

Complex flaws are not shaped like one function. The input is read in one place, handed through
two others, parked in a table, and reaches the dangerous operation in a different request. No
single agent sees the whole of it, and this engine never asks one to.

1. **Ground facts.** For each unit, a fact agent records, per function, where data comes from
   (outside input, a parameter, another function's result, a store) and where it goes (a dangerous
   operation, a call, the return value, a store), quoting the line at each end. A fact whose two
   quotes are really in the file is *verified*, by string matching and not by a model. Unverified
   facts are never used.
2. **Chains.** The orchestrator, which is plain code and no model, links facts from every unit
   into paths from outside input to a dangerous operation: through calls to the matching
   parameter, through return values, and through stores that one function writes and another
   reads. This is where the knowledge of many agents is combined. A function nothing is seen to
   call (a route handler, a command reached through a table) is taken as an entry point, and the
   chain is marked *assumed*.
3. **Defence.** A defence agent argues that the chain does not work. Each objection must quote a
   line and name the kind of protection it claims (a parameterised query, an allow-list, a path
   check and so on), so "nothing checks this" cannot be filed as an objection.
4. **Ruling.** A judge takes each objection in turn: does that line block the attack on this path
   or not? It may add a protection the defence missed. The outcome follows from those answers: a
   chain is confirmed only when no objection stands, no hop is broken, and the judge's verdict
   agrees.
5. **Outcome.** A confirmed chain becomes a finding at the dangerous line, with the function the
   path starts in recorded as its flow and the whole chain as its trace.

Two repair steps keep one bad answer from costing much: a fact that stops at a library call or at
a store nothing reads is sent back to the fact agent with that correction, and a unit whose facts
cannot be read is cut in two and each half is read on its own.

```sh
araxy scan . --engine graph --graph graph.json   # the report, plus every node and edge with its status
```

A name ending in `.mmd` gets a drawing instead of JSON: the confirmed chains as a Mermaid
flowchart. This one is from a real run on `bench/chains/py-job-runner`, with a small open-weight
model for the facts and the defence and a small hosted model as judge. A web request stores a
file name in a jobs table; a worker process reads it back later and puts it into a shell command.
Five facts from three files, recorded by agents that each saw one file, make up the path, and the
four objections the defence raised were each ruled out.

```mermaid
flowchart BT
  n0["ground · verified · app.py:14<br/>app.py submit_job: outside input the report field in the<br/>request JSON body reaches the call to jobqueue.enqueue line<br/>14"]
  n1["conclusion · verified · worker.py:62<br/>submit_job - enqueue - claim_next - process_next -<br/>export_pdf reaches os.path.join"]
  n2["defence · falsified · app.py:12<br/>The report value comes from the request JSON body, which is<br/>outside input, but the dangerous operation is on<br/>output_name, not report. Ruling: Line 12 only reads the<br/>report field and applies no check. The dangerous use is job<br/>output_name line 62 , which comes from the same outside<br/>request body via line 13, so the objection's premise that<br/>output_name is not reached is wrong."]
  n3["defence · falsified · jobqueue.py:34<br/>The report and output_name values are inserted via<br/>parameterised query placeholders, so no SQL injection<br/>occurs. Ruling: The parameterised INSERT on line 31-34<br/>prevents SQL injection only. It does nothing to stop the<br/>stored output_name from later being used in a path and in a<br/>shell command."]
  n4["defence · falsified · jobqueue.py:57<br/>The row data is returned as a dict from a database fetch no<br/>unsafe transformation is applied. Ruling: Line 57 converts<br/>the row to a dict and performs no sanitising, so the stored<br/>hostile value passes through unchanged."]
  n5["defence · falsified · worker.py:74<br/>The job dict reaches export_pdf, but the dangerous path is<br/>through job 'output_name' , which was validated earlier via<br/>parameterised query. Ruling: output_name is never validated<br/>anywhere on the path. The parameterised insert is not<br/>validation, and line 62 concatenates the raw value into a<br/>path that is then used in a shell string on line 63."]
  n6["outcome · confirmed · worker.py:62<br/>Shell command injection in export_pdf via output_name stored<br/>from submit_job"]
  n7["ground · verified · jobqueue.py:31<br/>jobqueue.py enqueue: parameter report reaches the store jobs<br/>line 31"]
  n8["ground · verified · jobqueue.py:57<br/>jobqueue.py claim_next: data read from jobs reaches the<br/>return value line 57"]
  n9["ground · verified · worker.py:62<br/>worker.py export_pdf: parameter job reaches the dangerous<br/>operation os.path.join line 62"]
  n10["ground · verified · worker.py:74<br/>worker.py process_next: the value returned by claim_next<br/>reaches the call to export_pdf line 74"]
  n0 --> n1
  n7 --> n1
  n8 --> n1
  n10 --> n1
  n9 --> n1
  n2 --> n1
  n3 --> n1
  n4 --> n1
  n5 --> n1
  n1 --> n6
  classDef ground fill:#1d4f91,stroke:#7fb3ff,color:#ffffff
  class n0,n7,n8,n9,n10 ground
  classDef conclusion fill:#8a6d1a,stroke:#ffd666,color:#ffffff
  class n1 conclusion
  classDef defence fill:#5c5c5c,stroke:#c8c8c8,color:#ffffff
  class n2,n3,n4,n5 defence
  classDef outcome fill:#5b2a86,stroke:#d0a6ff,color:#ffffff
  class n6 outcome
```

`graph.json` holds the nodes (`ground`, `conclusion`, `defence`, `outcome`), each with a status
(`verified`, `assumed`, `refuted`, `holds`, `falsified`, `confirmed`), and the edges between them,
for anyone who wants to check the reasoning behind a finding or a dismissal.

## Reviewing a change for bugs

`araxy pr --base REF --review bugs` (or `--review all` for bugs and security together) reviews the
changed code for defects that are not security flaws: a wrong condition, a value that can be
missing, a call that does not do what the author thinks, a translation in the wrong language. A
spotter lists what the change may have broken in each changed unit, shown with the changed lines
marked and the deleted lines listed; a checker rules on each suspicion, quotes the lines that
decide it, and writes the comment for the author. Changed files of any text type are reviewed,
not only source code. `--about "the pull request's title"` gives the reviewers that context, and
`--max-comments N` (default 5) keeps the review to the most serious and most certain defects.

Measured on ten held-out pull requests from Martian's Code Review Bench (31 known issues; none of
these pull requests was used for tuning), with `--strong`, five comments per pull request, and
Claude Opus 4.5 as the judge, the same judge model Martian used:

| Model doing every step | Precision | Recall | F1 | F2 | Cost |
| --- | --- | --- | --- | --- | --- |
| Claude Mythos 5.2 (effort medium) | 44.8% | 41.9% | 43.3 | 42.5 | about $4.90 per pull request at list price |
| GLM 5.3 (reasoning effort low) | 36.8% | 45.2% | 40.6 | 43.2 | about $0.09 per pull request |

Read these with their limits. Ten pull requests is a small sample: repeated runs of the same setup
moved F1 by about 8 points. The public leaderboard ranks tools by F2 over all 50 pull requests,
where the leading tools score about 58 to 65, so this is not a leaderboard result. Changes that
raised the score on the ten tuning pull requests mostly did not carry over to these held-out ones.

### Agent review (`--engine agents`)

`araxy pr --base REF --engine agents` replaces the spotter and checker with Claude Code agents. It
is the strongest bug reviewer in this repository and the most expensive, and it runs only Claude
models through a logged-in `claude` command.

1. **Snapshot.** The head tree of the change (from `git archive`, so no `.git` directory), its diff
   and the base version of every changed file are copied to a temporary directory.
2. **Hunt.** Eight agents review the change, each from a different angle: `general`, `behaviour`,
   `contracts`, `siblings`, `intent`, `security`, `details`, and `mythos` (the general prompt on the
   second model). Each is a `claude -p` call whose only tools are Read, Grep and Glob, confined to
   the snapshot, with no settings, MCP servers or saved session. Prompts are in
   [`src/araxy/lenses/`](src/araxy/lenses/).
3. **Merge.** One call without tools groups the pooled comments by the defect they describe. A
   defect's `support` is the number of agents that found it.
4. **Rank.** The second model scores how much each defect matters, three times; `importance` is the
   mean.
5. **Post.** A logistic model of importance, support and rank gives each defect a probability of
   being a real, important defect. Those at or above `--threshold` (default 0.3) are reported. The
   weights ship in [`src/araxy/agent_weights.json`](src/araxy/agent_weights.json).

Models: Claude Opus 5.5 (effort high) for seven agents and the merge, Claude Mythos 5.2 (effort
medium) for the `mythos` agent and the ranking. `--model` and `--judge-model` change the two seats,
`--lenses` the agents. A review makes about 15 model calls. On the benchmark below, the hunt alone
used about $3.50 of usage per pull request at list price, run on a Claude subscription.

Measured on 29 held-out pull requests from [Martian's Code Review
Bench](https://github.com/withmartian/code-review-benchmark) (offline benchmark, 95 known issues
in the `core` profile), scored with Claude Opus 4.5 as the judge, the judge model of Martian's
published results. The other tools' scores are computed from the per-pull-request results Martian
publishes, restricted to the same 29 pull requests and ranked by F2, the leaderboard's metric:

| # | Tool | F2 | F1 | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| 1 | Augment | 70.0 | 66.3 | 61.1% | 72.6% |
| 2 | Qodo Extended | 66.5 | 66.7 | 67.0% | 66.3% |
| 3 | Cubic v2 | 65.3 | 65.3 | 65.3% | 65.3% |
| 4 | **Araxy, `--engine agents`** | **63.1** | **58.9** | **52.9%** | **66.3%** |
| 5 | Qodo v2 | 61.6 | 59.4 | 56.1% | 63.2% |
| 6 | GitHub Copilot v2 | 60.6 | 51.8 | 41.7% | 68.4% |
| 7 | Sourcery | 57.9 | 53.7 | 47.9% | 61.1% |
| 9 | Macroscope | 53.9 | 55.9 | 59.5% | 52.6% |
| 10 | CodeRabbit | 52.3 | 43.1 | 33.3% | 61.1% |
| 11 | Cursor Bugbot | 51.9 | 54.2 | 58.5% | 50.5% |
| 12 | Greptile v4.1 | 51.1 | 51.9 | 53.3% | 50.5% |
| 16 | Claude Code (CLI) | 45.3 | 45.3 | 45.3% | 45.3% |

Ranks count all 22 tools; rows 8 and 13-22 are left out for space.

How the number was kept honest (the scripts, the 29 reviews and every judge verdict are in
[`bench/code-review`](bench/code-review/), so the score can be checked without spending anything):

- **Held out.** The benchmark has 50 pull requests. Twenty were used for every design and tuning
  decision; one could not be prepared; the other 29 were not looked at until the end.
- **Frozen first.** Before the 29 were reviewed, the prompts, the merge and ranking steps and the
  posting model were frozen and their SHA-256 hashes written down. The 29 were then reviewed and
  judged once. The prompts and weights in this repository are byte-for-byte the frozen ones.
- **Calibrated without peeking.** The posting model was fitted on the 20 tuning pull requests with
  leave-one-repository-out cross-validation, which predicted F1 59.9. The held-out result was 58.9.

Read it with its limits:

- **One run on 29 pull requests.** Resampling the pull requests puts F1 between about 49 and 68
  (95% bootstrap). Against the same pull requests, the gap to Greptile v4.1 (+7.0 F1) is likely but
  not certain (paired bootstrap −3.6 to +17.8); the top three are ahead in 91-96% of resamples.
- **Not the leaderboard.** Martian publishes only tools with public usage and runs its own
  pipeline; Araxy has neither. The judge here is this repository's harness with Martian's judge
  prompt and model, not Martian's full pipeline, and the leaderboard's own numbers are over all 50
  pull requests.
- **Same repositories.** The 20 tuning pull requests come from the same five projects as the 29.
- **Harness, then engine.** The score was produced by the research harness this engine was ported
  from, with the same prompts, models and weights. The engine itself has been run end to end on
  a single pull request, not rerun on the whole benchmark.
- **Cost.** At about $3.50 per pull request, it costs far more than a hosted review product.

## Install

Requires Python 3.11 or later. Araxy has no runtime dependencies outside the standard library.

```sh
git clone https://github.com/kysuma/araxy.git
cd araxy
python -m venv .venv
.venv/bin/pip install -e .          # add ".[dev]" for pytest
```

This installs the `araxy` command.

## Configuration

Araxy talks to any server that speaks the OpenAI chat-completions protocol (`POST
{base_url}/chat/completions`). That covers most hosted APIs for open-weight models and local
servers such as vLLM, Ollama, llama.cpp and LM Studio.

| Variable         | Required | Meaning                                                      |
| ---------------- | -------- | ------------------------------------------------------------ |
| `ARAXY_BASE_URL` | yes      | The API root, an `http://` or `https://` URL such as `https://host/v1` |
| `ARAXY_MODEL`    | yes      | The model name the server expects                            |
| `ARAXY_API_KEY`  | no       | Sent as `Authorization: Bearer ...` when set; leave unset for local servers |

`--base-url` and `--model` override the first two. The key is only ever read from
`ARAXY_API_KEY`, never from a command-line flag, so it does not end up in shell history or
process listings.

`ARAXY_JUDGE_MODEL` (or `--judge-model`) names a second model on the same server for the judging
step alone (the sceptic in the line, the ruling in the claim graph, the checker in the bug
review). That step decides whether a lead is reported, and it is where a small model is weakest,
so a cheap model for the other steps with a stronger judge is usually the better trade.

Some settings are not part of the protocol and differ between providers:

| Variable                      | Meaning |
| ----------------------------- | ------- |
| `ARAXY_EXTRA_BODY`            | A JSON object merged into every request, for example `{"reasoning": {"enabled": false}}` to stop a model thinking before each answer (OpenRouter's spelling) |
| `ARAXY_OUTPUT_HEADROOM`       | Tokens added to every call's output limit, for models whose thinking counts against it |
| `ARAXY_JUDGE_EXTRA_BODY`, `ARAXY_JUDGE_OUTPUT_HEADROOM` | The same two settings for the judging step only, so one model can answer the other steps directly and think only when it judges |
| `ARAXY_JUDGE_BASE_URL`, `ARAXY_JUDGE_API_KEY` | Another server and key for the judging step only, for example a cheap hosted model for the other steps and a local proxy for the judge |

A reply that is cut off at the output limit is asked again with more room, up to four times the
limit. TLS certificates are always verified; where Python ships without a certificate store (the
python.org build for macOS before its certificate script is run), the system's store is used.

A hosted OpenAI-compatible endpoint:

```sh
export ARAXY_BASE_URL=https://api.your-provider.example/v1
export ARAXY_MODEL=your-model-name
export ARAXY_API_KEY=...            # from your provider
```

A local server (Ollama shown; vLLM's default is `http://localhost:8000/v1`):

```sh
export ARAXY_BASE_URL=http://localhost:11434/v1
export ARAXY_MODEL=qwen2.5-coder:7b
unset ARAXY_API_KEY
```

`ARAXY_BASE_URL=claude-code:` instead runs every call through the local `claude` command in print mode, so a Claude Code login works with no API key; `ARAXY_MODEL` and `ARAXY_JUDGE_MODEL` name the models.
`ARAXY_CLAUDE_EFFORT` (and `ARAXY_JUDGE_CLAUDE_EFFORT` for the judge) sets `--effort` to low, medium, high, xhigh or max; the output limit is not passed, since the command has no flag for it.

The code under review is sent to whichever endpoint `ARAXY_BASE_URL` names. Use a local server
if the code must not leave your machine.

## Usage

```sh
araxy scan [PATH]                          # review every source file under PATH (default ".")
araxy pr [PATH] --base REF [--head REF]    # review only what a change touched
araxy bench CASES.json                     # run the CVE review benchmark, print a score table
```

`araxy pr` reviews the units that overlap lines the change added, or that sit next to lines it
removed, as reported by `git diff BASE...HEAD` (`--head` names a different head ref). Each
finding is marked with whether the change introduced it: the change touched its quoted
evidence or any line between its entry point and its sink. So new attacker input one line above
an old sink counts, and so does deleting the check that used to guard it.

The author of a change must not be able to switch the review off, so in `pr` mode a changed file
is reviewed even if its path or header says it is vendored or generated, a `.gitattributes`
entry cannot hide it as binary, and a changed source file that still cannot be read (too large,
binary content, a symlink) is reported as an error and the run exits 3 instead of 0.

Common options:

| Option | Default | Meaning |
| ------ | ------- | ------- |
| `--format {markdown,json,sarif}` | `markdown` | Report format |
| `--output FILE` | stdout | Where the report goes |
| `--include GLOB`, `--exclude GLOB` | | Repeatable; matched against repo-relative paths; exclude wins |
| `--max-calls N`, `--max-tokens N` | unlimited | Budget limits for the whole scan |
| `--concurrency N` | `8` | Model calls in flight at once, across units and the leads inside them |
| `--min-confidence F` | `0.6` | Sceptic confidence needed to report a finding |
| `--fail-on {critical,high,medium,low,never}` | `high` | Exit 1 if a finding at or above this severity is reported; in `pr`, only findings the change introduced count |
| `--model`, `--base-url` | | Override `ARAXY_MODEL`, `ARAXY_BASE_URL` |
| `--judge-model MODEL` | | A second model for the judging step only (or `ARAXY_JUDGE_MODEL`) |
| `--engine {line,graph,agents}` | `line` | Which security engine to use; see [Two engines](#two-engines). `agents` (`pr` only) runs the [agent review](#agent-review---engine-agents) instead |
| `--lenses NAMES` | all but `gaps` | With `--engine agents`: the hunting agents, comma-separated |
| `--threshold F` | `0.3` | With `--engine agents`: post defects whose calibrated probability is at least F |
| `--weights FILE` | shipped | With `--engine agents`: a different posting model |
| `--graph FILE` | | With `--engine graph`: write the claim graph as JSON |
| `--review {security,bugs,all}` | `security` | What to look for; `bugs` and `all` need `araxy pr` |
| `--about TEXT` | | `pr`: the pull request's title, for the bug reviewers |
| `--max-comments N` | `5` | `pr` with `--review bugs` or `all`: report at most N defects |
| `--trace FILE` | | Write what every step said about every lead, one JSON object per line |
| `--cache DIR` | | Keep every model reply in DIR (or `ARAXY_CACHE_DIR`) and reuse it when the same call comes again, so a rerun pays only for the calls that failed or changed |
| `--dry-run` | | List the files and units that would be reviewed and an upper bound on model calls, without calling a model |
| `-q`, `--quiet` | | No progress on stderr |

Progress goes to stderr; only the report goes to stdout.

Exit codes:

| Code | Meaning |
| ---- | ------- |
| 0 | Clean |
| 1 | Findings at or above `--fail-on` |
| 2 | Usage or configuration error (bad path, missing `ARAXY_*` variable, git failure) |
| 3 | The scan ran but hit errors or its budget, and found nothing to fail on |

Examples:

```sh
araxy scan . --dry-run
araxy scan src --exclude 'tests/*' --max-calls 2000 --output araxy-report.md
araxy pr . --base origin/main --format sarif --output araxy-report.sarif
```

### Which files are reviewed

Files are selected by extension (Python, JavaScript, TypeScript, Go, Rust, C, C++, Java, Kotlin,
Ruby, PHP, C#, Swift, Scala and shell). Inside a git work tree, `.gitignore` is honoured. Araxy
skips files over 400 KB, binary files, symlinks, anything resolving outside the scanned
directory, vendored and generated code (`node_modules`, `vendor`, `third_party`, `dist`,
`build`, virtual environments, minified JavaScript, protobuf output, lock files) and files whose
first lines say they are generated and must not be edited. Test code is kept. Line numbers are
counted the way git counts them (a line ends at a newline, nothing else), so they match your
editor, the diff and the SARIF viewer.

## Output formats

- **markdown** (default): a report for a developer. A summary line and table, then one section
  per finding with what is wrong, the impact, how it is triggered, the verified evidence lines,
  the trace from entry point to sink, and the fix. It ends with scan details (units reviewed,
  model calls, tokens, time), any errors, and a note if the budget stopped the scan early.
  Model-written text is escaped so it cannot inject HTML, links or break out of code blocks.
- **json**: the full scan result, with a top-level `araxy_version`, `findings`, `stats`,
  `errors` and `budget_exhausted`. Each finding has `id` (`ARX-001`, ...), `title`, `cwe`,
  `severity`, `confidence`, `file`, `line`, `end_line`, `description`, `impact`,
  `reproduction`, `fix`, `evidence` (`file`, `line`, `quote`), `trace`,
  `introduced_by_change` (`true`/`false` in `pr`, `null` in `scan`) and `flow_file`,
  `flow_line`, `flow_end_line` (the reviewed file and the lines from entry point to sink).
- **sarif**: a SARIF 2.1.0 log for GitHub code scanning and similar tools. One rule per CWE,
  severity mapped to `error`/`warning`/`note` plus a `security-severity` score, evidence as
  related locations, and a fingerprint that does not change when the code moves to other lines.

Severities are `critical`, `high`, `medium`, `low` and `info`.

## Benchmark

`araxy bench CASES.json` measures how well a model and configuration find known flaws. A case is
a real change that introduced a vulnerability later assigned a CVE; the scanner is shown only
that change and scores if it flags the flaw. Araxy ships no case data: you supply the file, so
the set can be refreshed with recent CVEs that a model is unlikely to have memorised.

```json
{
  "cases": [
    {
      "id": "CVE-YYYY-NNNNN",
      "repo": "checkouts/project",
      "base": "a1b2c3d",
      "head": "e4f5a6b",
      "expected": [
        {"file": "src/handler.py", "start_line": 40, "end_line": 52, "cwe": "CWE-78", "note": "optional"}
      ],
      "severity": "high",
      "description": "optional"
    }
  ]
}
```

- `id`, `repo`, `base`, `head` and a non-empty `expected` list are required. `repo` is a local
  checkout; a relative path is resolved against the cases file's directory. `base` is the ref
  before the change and `head` the ref that introduced the flaw.
- Each expected flaw needs `file`, `start_line` and `end_line` (1-based, inclusive,
  `start_line <= end_line`). `cwe`, `note`, `severity` and `description` are optional.
- Malformed files, duplicate ids and bad line ranges are rejected with an error naming the case
  and field.

Scoring: a finding hits an expected flaw when it is in the same file and its line range, or any
of its evidence lines, falls within the expected range widened by 3 lines on each side. A hit
with the expected CWE (or when none is given) counts as **found**; a hit with a different CWE
counts as **located**. Findings that hit nothing are **false positives**. A case is solved when
every expected flaw is found. The totals report recall (found / expected) and precision
(found / (found + false positives)). A case whose scan fails counts as unsolved.

### Synthetic apps

`bench/apps` holds 20 small, deliberately flawed apps in 12 languages: 100 planted flaws and 80
safe look-alikes (functions that do the same kind of thing correctly). Each app has a
`GROUND_TRUTH.json`. They are test data: read by the scanner, never run.

```sh
export ARAXY_BASE_URL=... ARAXY_MODEL=...     # and ARAXY_API_KEY, ARAXY_JUDGE_MODEL if wanted
bench/run.sh my-run                           # reports and SCORE.txt land in bench/results/my-run/
python3 bench/check_apps.py bench/apps/*/     # checks every answer key against its files
```

A flaw counts as found when a finding's own location falls inside the flawed function (or, for a
flaw that crosses files, inside the helper that holds the dangerous line). A finding anywhere
else is a false alarm. Results so far are in [`bench/README.md`](bench/README.md).

These apps are easier than real code: each flaw sits in one short function, and nothing depends
on a framework's behaviour. A good score here is necessary, not sufficient.

## Responsible use

- Review only code you own or are authorised to assess.
- Araxy reads files under the directory you name and nothing else. It does not run the code,
  does not contact the systems that code belongs to, and does not produce exploits; reproduction
  steps are descriptions in words.
- The code is sent to the model endpoint you configure. Make sure that is acceptable for the
  code in question.
- Findings are model output that passed automated checks, not proof. A person should confirm
  each one before acting on it or reporting it.

## Not built yet

- Testing live targets. Araxy is static review only and sends no traffic to running systems.
- Fine-tuning models for the individual steps.
- A hosted service. Araxy runs where you run it, against the model endpoint you choose.
- Per-step model selection beyond the judge. The `Swarm` class accepts a different model for
  each step; the CLI exposes that for the judging step only (`--judge-model`).
- A benchmark of real CVEs. `bench/apps` and `bench/chains` are synthetic.
- In the claim graph: calls made through a table or a callback are not resolved (the called
  function is treated as an assumed entry point), and facts are about data flow only, so a flaw
  that is purely a missing permission check or a logic error is out of its reach.
- A score for the bug review from Martian's own evaluation pipeline. The agent review was scored on
  29 held-out pull requests with this repository's judge harness (Martian's judge prompt and model).
- The agent review with models other than Claude: it runs through the `claude` command only.

## Development

```sh
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
```

A GitHub Actions workflow that runs the tests on Python 3.11 and 3.13 is in
`docs/workflows/ci.yml`; copy it to `.github/workflows/ci.yml` to turn it on. An example workflow
that runs `araxy pr` on pull requests of another repository is in
`docs/workflows/araxy-pr.yml.example`.

Tests use `araxy.llm.ScriptedModel` in place of a real model, make no network calls, and write
temporary files only under pytest's `tmp_path`. See `docs/ARCHITECTURE.md` for how the modules
fit together and `docs/CONTRIBUTING-AGENTS.md` for the rules every module follows.

## Licence

None has been chosen yet; see `LICENSE-NOTE.md`.
