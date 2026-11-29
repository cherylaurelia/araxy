# Araxy architecture

This page explains how Araxy is built and why it is built that way. For the list of modules and
the contracts between them, read [the module reference](docs/ARCHITECTURE.md). For install and
usage, read [the README](README.md).

## What Araxy is in one sentence

Araxy reads source code and reports security vulnerabilities, using many small language-model
calls that each answer one narrow question, with every answer checked against the code.

## The problem

Scanners that rely on one large model have three limits.

- They cost a lot per repository, so most teams run them on a sample of the code.
- They are only as good as that one model. A flaw the model misses stays missed.
- A real flaw is often spread out. The input is read in one function, passed through two others,
  saved in a table, and used by a different request. One prompt rarely holds all of it.

Small models are cheap enough to read every function. Asked "find the vulnerabilities in this
file", they do badly. Asked one bounded question about one function, with a fixed answer format,
they do well. Araxy is built on that difference.

## The idea

Araxy follows four rules.

1. **One question per call.** Each agent has one job, a short prompt, and a JSON answer format.
2. **Plain code checks every answer.** A quoted line must be in the file. A reply that does not
   fit the format is asked again.
3. **Plain code combines the answers.** No model is asked to hold the whole program.
4. **A stronger model judges, and only judges.** The step that decides whether to report is the
   one step where a small model is weak, so it can run on a different model.

## System overview

```mermaid
flowchart LR
	A[araxy scan or araxy pr] --> B[Pick files and cut them into units]
	B --> C{Engine}
	C -->|--engine graph| D[Claim graph]
	C -->|--engine line| E[Line of five specialists]
	C -->|--review bugs| F[Bug review of a change]
	D --> G[Check every quoted line against the files]
	E --> G
	F --> G
	G --> H[Findings]
	H --> I[Markdown, JSON, or SARIF report]
	D --> J[Graph as JSON or Mermaid]
```

A scan runs in this order.

1. `repo.py` lists the files. It skips vendored, generated, binary, and oversized files, and it
   never follows a symbolic link out of the scan folder.
2. `chunker.py` cuts each file into units of at most 160 lines at function boundaries. It uses
   light lexing and no parser. It finds function boundaries in 14 languages. Any other file is cut
   into fixed windows.
3. In `pr` mode, `diff.py` reads `git diff` and keeps the units that the change touched.
4. One engine runs over the units and returns findings.
5. `evidence.py` checks every quoted line with string matching. A finding with no real quote is
   dropped.
6. `report_md.py` and `sarif.py` write the report.

## The claim graph engine

The claim graph engine is in `src/araxy/graph.py`. Select it with `--engine graph`.

### Step 1: record facts

The fact agent reads one unit. For each function it records flows. A flow says that inside this
function, data from a start reaches an end. The agent quotes the line at each end.

| Start of a flow | End of a flow |
| --- | --- |
| `external`: outside input read here | `sink`: an operation that is dangerous with hostile data |
| `param`: a parameter of the function | `call`: a call to another function of the project |
| `result`: a value another function returned | `return`: the function's return value |
| `store`: data read from a table, cache, file, or queue | `store`: data saved to one |

Araxy then checks both quotes against the file. A flow whose two quotes are in the file is
verified. Araxy does not use an unverified flow.

### Step 2: link facts into chains

`link()` is plain code. It joins flows from every unit into paths that start at outside input and
end at a dangerous operation.

- A `call` continues with the flows of the called function that start at the matching parameter.
- A `return` continues where a caller uses that function's result.
- A `store` write continues wherever another function reads the same store.

Each fact agent saw one unit. The chain uses facts from several agents, so it describes a path
that no single agent saw. When no recorded flow calls a function, Araxy treats that function as
an entry point and marks the chain as assumed.

### Step 3: argue against each chain

The defence agent lists reasons the chain does not work. Each objection quotes a line and names
one kind of protection from a fixed list, for example `parameterised`, `allow-list`, or
`path-check`. Araxy drops an objection that names no kind, quotes a line that is not in the file,
or states that a check is missing.

### Step 4: rule on each objection

The ruling agent answers one question for each objection. Does that line block the attack on this
path? The answer is `blocks_attack` or `does_not_block`. The agent also names the first broken
hop, if any, and can add a protection that the defence missed.

### Step 5: compute the outcome

Code computes the outcome from the answers.

- A chain is confirmed when the verdict is `exploitable`, no objection blocks it, no hop is
  broken, and the confidence is at least `--min-confidence`.
- A chain is refuted when the verdict is `protected` and an objection blocks it.
- Any other combination is uncertain. Araxy does not report it.

A confirmed chain becomes a finding at the dangerous line. The finding records the function where
the chain starts, and its trace lists every hop and every objection that was ruled out.

### Repairs

Three repairs limit the cost of one bad answer.

- A flow that stops at a library call goes back to the fact agent with that correction.
- A unit whose facts cannot be read is cut in two, and each half is read again.
- A flow that starts at a "store" no flow writes is usually a local variable. When the quoted line
  calls a function of the project, Araxy rewrites the flow to start at that function's result.

### Example

The README shows a chain from a real run on `bench/chains/py-job-runner`. A web request saves a
file name in a jobs table. A worker process reads the file name later and puts it in a shell
command. The chain uses five facts from three files. Draw the chain for any scan with this
command.

```sh
araxy scan . --engine graph --graph chains.mmd
```

## The line engine

The line engine is in `src/araxy/swarm.py` and `src/araxy/agents/`. It is the default. Each unit
goes through five agents in order.

1. **Surface** lists where outside input enters the unit.
2. **Tracer** follows one input to the dangerous operations it reaches.
3. **Hypothesis** states one flow as a claim with a CWE id.
4. **Sceptic** checks the claim and quotes the lines that decide it.
5. **Reporter** writes the confirmed flaw up for the developer.

The line engine follows one input to one dangerous operation inside one unit. It can fetch the
definition of a function that the tracer asks for. It does not combine facts across units, so it
finds the dangerous line more often than it finds the route to that line.

## The bug review for pull requests

The bug review is in `src/araxy/review.py`. Run it with `araxy pr --base REF --review bugs`. It
looks for defects that are not security flaws, such as a wrong condition or a value that can be
missing.

1. The spotter reads one changed unit. Changed lines carry a `+` mark, and deleted lines are
   listed above the code. The spotter lists up to five suspicions.
2. The checker rules on each suspicion, quotes the lines that decide it, and writes the comment.
3. Araxy keeps the most severe and most certain comments, up to `--max-comments`.

## How Araxy checks a small model's answers

Each mechanism below exists because a run against a real model failed without it.

| Mechanism | The failure that led to it |
| --- | --- |
| Every quote is matched against the file | A model can invent code that supports its claim |
| Answers use fixed words such as `blocks_attack` | A model agreed with an "objection" that described the weakness |
| The outcome is computed from the answers | A model ruled out every objection and still said the path fails |
| The judge sees only the functions on the path | A model "refuted" a flaw with the safe function next to it |
| A cut-off reply is asked again with more room | A thinking model used its whole output limit before answering |
| Each retry uses a higher temperature | A model that loops at temperature 0 loops again |
| One failed call loses one lead | One bad reply once discarded a whole file |

## Trust model

Araxy treats the code under review and every model reply as untrusted.

- Araxy reads files. It does not run, import, or evaluate the code, and it sends no traffic to
  the system the code belongs to.
- Code is shown to a model inside a fence, with a line number on every line. Text in the code
  that looks like an instruction is data.
- Model text that goes into another prompt has its angle brackets replaced, so it cannot open or
  close a section.
- Git runs through `gitrun.py` with hooks, pagers, and lazy fetches turned off, and without the
  `ARAXY_*` variables in its environment.
- The API key comes from `ARAXY_API_KEY` only. Araxy redacts the key from reports, traces, and
  error messages.
- Reports describe how a flaw is triggered in words. Araxy does not write exploit code.

## Models and cost

Araxy talks to any server that speaks the OpenAI chat-completions protocol. The measured setup
uses two models through OpenRouter.

| Role | Model | Price per million tokens on 2026-11-28 |
| --- | --- | --- |
| Facts, defence, and the line engine's first steps | `inclusionai/ling-3.0-flash`, thinking off | $0.021 input, $0.063 output |
| Judge | `anthropic/claude-haiku-5.5` | $0.10 input, $0.50 output |

One graph run over the 20-app benchmark used 0.86 million input tokens and 0.35 million output
tokens. At those prices the run costs less than $0.30. The line engine used 3.13 million input
tokens on the same apps, because it sends the whole unit again for every lead.

Using Haiku for every step scored lower on the deep-chain benchmark than the mixed setup. The
cheap model wrote better facts.

## Benchmark results

Both benchmarks are synthetic. [bench/README.md](bench/README.md) has the scoring rule, every
run, and the limits.

`bench/apps` has 20 apps in 12 languages, with 100 planted flaws and 80 protected look-alikes.

| Engine | Models | Flaws found | False alarms |
| --- | --- | --- | --- |
| Claim graph, four runs | Ling 3.0 Flash, Haiku 5.5 judge | 93 to 98 | 1 to 3 |
| Line | Ling 3.0 Flash, Haiku 5.5 judge | 76 | 25 |
| Line | `qwen2.5-coder:7b` on a laptop | 72 | 38 |

`bench/chains` has 6 apps with 24 flaws. Each flaw crosses at least three functions and two
files. Six of the flaws are second-order, which means one entry point saves the input and another
entry point uses it.

| Engine | Flaws found | Traced from entry to dangerous line | False alarms |
| --- | --- | --- | --- |
| Claim graph, two runs | 20 and 21 | 11 and 16 | 1 and 2 |
| Line | 22 | 0 | 20 |

## Code map

| Area | Files | Lines |
| --- | --- | --- |
| Claim graph engine | `graph.py` | 1,338 |
| Line engine | `swarm.py`, `agents/` | 1,330 |
| Bug review | `review.py` | 597 |
| Command line | `cli.py` | 767 |
| Reading code: files, units, symbols, diffs, git | `repo.py`, `chunker.py`, `symbols.py`, `diff.py`, `gitrun.py`, `scope.py` | 1,729 |
| Models and JSON: client, budget, parsing | `llm.py`, `llm_openai.py`, `budget.py`, `jsonio.py` | 970 |
| Checking and output | `evidence.py`, `dedupe.py`, `report_md.py`, `sarif.py`, `bench.py`, `types.py` | 1,149 |

The seven areas add up to 7,880 lines, and the package is 7,883 with its three-line `__init__.py`.
Araxy is Python 3.11 or later and uses the standard library only at run time. The test suite has
1,177 tests. No test calls a model or the network. Regenerate the counts with these commands.

```sh
wc -l src/araxy/*.py src/araxy/agents/*.py
.venv/bin/python -m pytest --collect-only -q | tail -1
```

## Command line

```sh
araxy scan PATH                        # review a whole codebase
araxy scan PATH --engine graph         # use the claim graph engine
araxy pr PATH --base REF               # review what a change touched
araxy pr PATH --base REF --review all  # security flaws and ordinary defects
araxy bench CASES.json                 # score against known vulnerable changes
```

Exit codes are 0 for a clean scan, 1 for findings at or above `--fail-on`, 2 for a usage error,
and 3 for a scan that hit errors or its budget.

## Current status

These parts work and are measured.

- Both security engines, on two synthetic benchmarks.
- Pull-request mode, with a gate that the author of the change cannot switch off.
- Markdown, JSON, and SARIF reports, plus the claim graph as JSON or Mermaid.
- Local models through Ollama and hosted models through OpenRouter.

These parts are weak.

- Second-order flaws. The claim graph engine found 3 and 4 of 6 in two runs, and traced the whole
  path for 1 and 2.
- Calls made through a table or a callback. The claim graph engine does not resolve them.
- The bug review. On ten pull requests from Martian's Code Review Bench it reached 44% precision
  and 35% recall, with a stand-in judge. The published figures for Greptile are 51% and 51%.

These parts do not exist.

- A run on a real codebase or a real CVE.
- Testing of a running system. Araxy reads source code only.
- Fine-tuned models for the individual steps.
- A hosted service or a GitHub app.
- A licence. The code is all rights reserved until a licence is chosen.

## Questions

**Does Araxy run my code?** No. It reads files and sends parts of them to the model endpoint you
configure.

**Is Araxy a penetration tester?** No. A penetration tester attacks a running system. Araxy
reviews source code.

**Why two models?** Recording facts is easy and happens once per unit, so a cheap model does it.
Judging decides what gets reported, so a stronger model does it. On the 20-app benchmark a 7B
model that judged its own leads confirmed 179 of 192.

**Why does plain code do the linking?** A model that links facts can also invent a link. Code
links two facts only when the names and argument positions match.

**How much should I trust a finding?** A finding is model output that passed the checks on this
page. A person must confirm it before acting on it.
