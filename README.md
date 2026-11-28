# Araxy

Araxy reviews source code for security vulnerabilities, either a whole repository or only the
lines a pull request changed, and writes a report its owners can act on. It does the review with
a swarm of small, cheap language-model agents, each of which does one narrow step of the work.

Araxy only reads code. It never executes, imports or evaluates the code it reviews, never
contacts a running system, and never writes working exploits.

Status: version 0.1.0, early and under construction. It has been run against one small local
model on a synthetic benchmark (see [Benchmark](#benchmark)); it has not yet been tried on real
codebases or real CVEs.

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

`ARAXY_JUDGE_MODEL` (or `--judge-model`) names a second model on the same server for the sceptic
step alone. That step decides whether a lead is reported, and it is where a small model is
weakest, so a cheap model for the other four steps with a stronger judge is often the better
trade.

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
| `--judge-model MODEL` | | A second model for the sceptic step only (or `ARAXY_JUDGE_MODEL`) |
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
  each step; the CLI exposes that for the sceptic step only (`--judge-model`).
- A benchmark of real CVEs. `bench/apps` is synthetic.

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
