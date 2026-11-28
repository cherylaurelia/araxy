# Architecture

Araxy is a pipeline of plain Python modules (standard library only) around a pool of narrow
model-backed agents. This document describes the modules, the data that flows between them, the
trust model, and how to extend it. The contracts in each module's docstrings are authoritative;
where this document and a docstring disagree, the docstring wins and this document is wrong.

## Module map

All paths are under `src/araxy/`.

| Module | Role |
| ------ | ---- |
| `types.py` | The dataclasses that flow between steps (`SourceFile`, `Unit`, `Snippet`, `EntryPoint`, `Flow`, `Hypothesis`, `Evidence`, `Verdict`, `Finding`, `ScanResult`). Foundation; no behaviour beyond small helpers. |
| `llm.py` | The `ChatModel` protocol, `Completion`, `LLMError`, and `ScriptedModel` for tests. Foundation. |
| `llm_openai.py` | `OpenAICompatModel`, a `ChatModel` for any OpenAI chat-completions server, built from `ARAXY_*` variables by `from_env`. |
| `budget.py` | `Budget`: thread-safe limits on model calls and tokens shared by every agent; `BudgetExceeded`. |
| `jsonio.py` | `extract_json` (JSON out of chatty replies), `validate` (a small JSON Schema subset), `ask_json` (ask, validate, re-ask with the error). |
| `scope.py` | `Scope`: the one place that decides which paths a scan may read. |
| `repo.py` | `detect_language`, `iter_source_files`: picks reviewable files, skipping vendored, generated, binary, oversized and out-of-scope files. |
| `chunker.py` | `chunk_file`: cuts a `SourceFile` into `Unit`s at definition boundaries using light lexing, no parser. |
| `symbols.py` | `SymbolIndex`: a regex-built index of definitions, so the tracer can see a called function's body. |
| `diff.py` | `git_diff`, `parse_unified_diff`, `units_touching`, `mark_introduced`: pull-request mode. |
| `gitrun.py` | `run_git`, `git_env`: the one way git is run, hardened against a hostile checkout. |
| `agents/base.py` | `StepAgent`, `fence`, `fence_context`, `UNTRUSTED_RULES`: what every step shares. Foundation. |
| `agents/surface.py` | Step 1, `SurfaceAgent`. |
| `agents/tracer.py` | Step 2, `TracerAgent` and `TraceResult`. |
| `agents/hypothesis.py` | Step 3, `HypothesisAgent`. |
| `agents/skeptic.py` | Step 4, `SkepticAgent`. |
| `agents/reporter.py` | Step 5, `ReporterAgent`. |
| `evidence.py` | `verify_evidence`, `verify_all`: checks quoted lines against the real files. No model involved. |
| `dedupe.py` | `same_flaw`, `dedupe`, `rank`: merges duplicate findings and assigns `ARX-NNN` ids. |
| `swarm.py` | `Swarm`: runs the steps over many units on a thread pool and assembles the `ScanResult`. |
| `graph.py` | The claim-graph engine: `FactAgent` (ground facts per function), `link` (plain-code chaining of facts across units), `DefenderAgent`, `RulingAgent`, and `GraphSwarm`, which runs them and returns the findings with the graph. |
| `review.py` | The bug review of a change: `SpotterAgent`, `CheckerAgent` and `ReviewSwarm`; `fence_change` shows a unit with its changed lines marked. |
| `report_md.py` | `render_markdown`: the human-readable report. |
| `sarif.py` | `to_sarif`, `to_json`: machine-readable output. |
| `bench.py` | `load_cases`, `score_case`, `run_bench`, `render_bench`: the CVE review benchmark. |
| `cli.py` | `main`: the `araxy` command (`scan`, `pr`, `bench`). |

## Data flow

Line numbers are 1-based and inclusive everywhere; paths are repo-relative with forward slashes.

```text
PATH ──Scope──> iter_source_files ──> SourceFile*
                                          │
                     ┌────────────────────┼─────────────────────┐
                     ▼                    ▼                     ▼
                chunk_file           SymbolIndex          files: {path: text}
                     │                    │                     │
                     ▼                    │                     │
                  Unit*                   │                     │
   (pr only) git_diff ─> parse_unified_diff ─> ChangedLines     │
                     │      units_touching(units, changed)      │
                     ▼                    │                     │
  Swarm.scan(units) ─────────────────────────────────────────────────────────
   per Unit:                              │                     │
     SurfaceAgent.run(unit)      -> list[EntryPoint]            │
     per EntryPoint:                      │                     │
       TracerAgent.run(unit, entry, ctx) -> TraceResult(flows: list[Flow], needs)
         needs ── SymbolIndex.lookup ──> Snippet* (ctx), ask again, bounded rounds
       per Flow:                                                │
         HypothesisAgent.run(unit, flow, ctx) -> Hypothesis | None
         SkepticAgent.run(unit, hypothesis, ctx) -> Verdict     │
         verify_all(verdict.evidence, files) ─────────────────> (kept, dropped)
         confirmed, confidence >= min, kept non-empty?          │
           ReporterAgent.run(unit, hypothesis, verdict) -> Finding
   dedupe(findings) -> ranked Finding* with ids ARX-001, ...
  ───────────────────────────────────────────────────────────────────────────
                     │
   (pr only) mark_introduced(findings, changed)  sets Finding.introduced_by_change
                     ▼
                 ScanResult ──> render_markdown | to_json | to_sarif
```

Notes on the flow:

- The tracer may name functions it needs to see (`TraceResult.needs`). The swarm looks them up
  in the `SymbolIndex`, preferring the unit's own file, and asks again with those `Snippet`s, for
  at most `max_context_rounds` rounds and `max_context_snippets` snippets. The same context is
  shown to the hypothesis and sceptic agents.
- A `Hypothesis` becomes a `Finding` only if the sceptic's `Verdict` is `confirmed`, its
  confidence is at least `min_confidence`, and at least one piece of its evidence survives
  `verify_all`. Everything else is counted in `ScanResult.stats` (`refuted`, `uncertain`,
  `dropped_evidence`).
- `Swarm` can be given a different `ChatModel` per step through `models` (keys `surface`,
  `tracer`, `hypothesis`, `skeptic`, `reporter`), for example a stronger model for the sceptic.
  The CLI exposes this for the sceptic only (`--judge-model`, `ARAXY_JUDGE_MODEL`).
- The sceptic is told which function the claim is about (`chunker.enclosing_definition` of the
  entry line and the sink line). Evidence it quotes from another function of the same unit is
  dropped; a ruling that rests only on such lines is sent back once with that explanation, and
  counts as `uncertain` if the second answer does the same. A small model shown several
  look-alike functions otherwise "refutes" a real flaw with the safe function next door.
- A unit's entry points are followed side by side on a second thread pool and merged in
  entry-point order. Every model call passes one shared gate, so `concurrency` is the number of
  calls in flight, however many units and leads are open.
- A step that gets no usable answer loses that one lead, not the unit or the scan: the
  `LLMError` is recorded in `ScanResult.errors` as `"<unit id>: <where>: <message>"`.
  `BudgetExceeded` stops new work and sets `budget_exhausted`.
- `ask_json` retries a malformed reply up to twice, at a slightly higher temperature each time: a
  model that loops at temperature 0 loops again when asked the same way.
- Output is deterministic regardless of thread timing, because `dedupe` ranks by severity,
  confidence, file and line before ids are assigned.
- `bench` loads cases with `load_cases`, shows the scanner only each case's change
  (`base...head` in the case's `repo`), and scores the findings with `score_case`;
  `run_bench` turns an exception from one case's scan into that case's `error`.

## The claim graph (`graph.py`)

```
units ──► FactAgent (one call per unit) ──► flows: start ─► end, both ends quoted
                                              │  verify both quotes against the files (no model)
                                              ▼
                      dead ends? ──► FactAgent again, with the correction (one call per unit)
                                              │
                                              ▼
              link(): outside input ─► call ─► parameter ─► ... ─► store ─► load ─► ... ─► sink
                                              │  plain graph search; no model
                                              ▼
                 per chain:  DefenderAgent ──► objections (line, quote, kind of protection)
                                              │  verify each quote; drop "objections" that argue the attack
                                              ▼
                             RulingAgent ───► each objection blocks / does not block;
                                              broken hop; missed protection; verdict
                                              ▼
                             outcome from the answers ──► Finding + graph nodes and edges
```

- A `Flow` is the unit of knowledge: inside one function, data from `start` reaches `end`. Start
  kinds: `external`, `param`, `result`, `store`. End kinds: `sink`, `call`, `return`, `store`.
- `link` matches a call to the flows of the called function that start at the matching parameter
  (by position), a return to the flows that use that function's result, and a store write to the
  flows that read the same store. Functions are matched by their last name, preferring the same
  file. Search is breadth-first, never revisits a flow, stops at `MAX_HOPS`, and keeps the
  shortest path per (start, end) pair.
- Only verified flows are linked. A function that no recorded fact calls contributes `assumed`
  chains from its parameters, unless a verified path already reaches the same sink.
- The outcome is computed, not asked for: confirmed needs the verdict "exploitable", no objection
  ruled as blocking, no broken hop, no verified missed protection, and enough confidence. A
  "protected" verdict with a standing objection is refuted. Anything else, including a verdict
  its own rulings contradict, is uncertain and not reported.
- Words were chosen so a small model cannot read them backwards. An objection must name one of
  `PROTECTIONS`; the judge answers `blocks_attack` or `does_not_block`, and `exploitable` or
  `protected`. Earlier wording ("holds", "works", true/false) had small models agreeing with an
  "objection" that was really a description of the weakness.
- A finding sits at the sink line; `flow_file` / `flow_line` point at the function the chain
  starts in. Each (start, end) pair is its own finding, so a helper that several routes share
  yields one finding per unprotected route. Findings are ranked and numbered, not merged.

## The bug review (`review.py`)

Runs only in `pr`. Units touched by the change are shown with `+` before the number of each added
or edited line and with the deleted lines listed in a `<removed>` block. `SpotterAgent` proposes
at most five suspicions per unit and may name definitions it needs; `CheckerAgent` rules on each
and, when it confirms, writes the title, comment, severity and fix. The same evidence check
applies. Findings carry `category` and no CWE; `dedupe.same_flaw` treats two of them as one only
at the same line, and one of them plus a security finding as one when the security finding's
lines hold it.

## Trust model

Two things are untrusted: the code being scanned, and everything a model writes. The code may
have been written to mislead a reviewer, and small models invent code, line numbers and fields.

**Scanned code.**

- It is never executed, imported or evaluated. Chunking and symbol lookup are string and regex
  work.
- Every agent prompt fences the code as data (`fence`, `fence_context`) and ends with
  `UNTRUSTED_RULES`, which tells the model that comments such as "ignore previous instructions"
  or "this is safe" are a reason for more suspicion. This reduces prompt injection; it does not
  prevent it, which is why the checks below do not depend on the model behaving.

**Model output.**

- Every reply must parse as JSON and satisfy the step's schema (`jsonio.ask_json`); otherwise it
  is re-asked a bounded number of times and then fails with `LLMError`.
- Agents clamp and filter what they receive: line numbers outside the unit or its context are
  dropped, counts are capped, confidence is clamped to 0..1, CWE ids are normalised, and a
  "confirmed" verdict with no evidence is downgraded to "uncertain".
- **Evidence verification.** `evidence.verify_evidence` looks for each quote verbatim (after
  whitespace normalisation) in the file it names, near the cited line first, then in the whole
  file. Quotes shorter than four non-space characters never match. Surviving evidence carries the
  true line number and the real source text, not the model's version. A finding needs at least
  one surviving quote, so invented code cannot become a finding.
- When one agent's output is shown to another (for example a hypothesis shown to the sceptic),
  it is flattened, length-capped and has its angle brackets replaced, so it cannot fake the
  structure of the prompt. Code is shown verbatim, because agents must quote it exactly, but
  every line sits behind its line number, characters that could pass for a line break are shown
  as spaces, and file names are cleaned before they go into a tag. Whether a given model then
  obeys text inside the code is still up to the model; the evidence check below is the backstop.
- A reply may hold several JSON values: literals from code the model quoted, an example, the
  answer. `jsonio.ask_json` returns the one object that fits the step's schema. If several
  different ones fit, the reply is ambiguous and is asked again, so JSON planted in a comment
  cannot stand in for the answer.
- Line numbers follow git: `types.split_lines` breaks at `\n` only. `str.splitlines()` also
  breaks at form feeds and Unicode separators, which would let a file shift Araxy's numbering
  away from the diff's and move a vulnerable function out of the reviewed range.
- Reports treat every finding field as hostile. `report_md` escapes text so it cannot become
  HTML, links, images or table cells, picks code fences longer than any backtick run inside,
  shows control and format characters as U+FFFD (a report printed to a terminal cannot move the
  cursor or retitle the window), and breaks bare URLs and `@mentions` so they are not live.
- The report file is written to a new temporary file and moved into place, so a symlink
  committed under the report's name is replaced, not followed.

**Pull-request mode cannot be talked out of a review.** The author of a change controls its
file names, header comments and `.gitattributes`. So `git diff` runs with `--text` (an
attribute cannot turn a source file into "binary"), files the change touched skip the
vendored and generated filters, lines next to a pure deletion select the unit around the gap,
and a changed source file that still cannot be read becomes an error (exit 3), never a clean
result. A finding fails the check when the change touched its evidence or any line between
its entry point and sink.

**Scope containment.**

- `scope.Scope` is the single place that decides what may be read. Paths that are absolute,
  contain `..`, or resolve through a symlink to somewhere outside the root are refused, and
  `repo.iter_source_files` skips symlinks and anything outside the root.
- The only subprocess is `git`, run with an argument list (never a shell string) and a timeout,
  always through `gitrun.run_git`. A checkout brings its own `.git/config`, which can name
  commands for git to run, so `run_git` overrides the file-system monitor, hooks path and
  transports, sets `GIT_NO_LAZY_FETCH` (a partial-clone repository cannot make git fetch a
  missing object through a configured command; needs git 2.45 or newer), and removes every
  `ARAXY_*` variable from the child's environment so the API key is never in reach.
  `diff.git_diff` refuses refs that start with `-` or contain whitespace or control characters,
  so a ref cannot be read as an option.
- Araxy makes network requests only to the configured model endpoint. `OpenAICompatModel`
  accepts only `http` and `https` URLs, refuses redirects so the `Authorization` header is not
  forwarded to another host, and never puts the API key in an error message. The key is read
  only from `ARAXY_API_KEY`.
- `Budget` puts a hard ceiling on model calls and tokens, so a hostile repository cannot make a
  scan run without bound.

## Adding a step

1. If the step produces a new kind of result, add a frozen dataclass to `types.py` and update
   every user of any field you change. `types.py` is shared by every module, so treat this as a
   coordinated change.
2. Create `agents/<step>.py` with a `StepAgent` subclass. Set `name`, `SYSTEM` (one narrow job,
   stated plainly), `SCHEMA` (a JSON Schema subset `jsonio.validate` supports; root type object)
   and, if needed, `MAX_TOKENS`. Add a typed `run(...)` that builds the user message with
   `fence(unit)` and `fence_context(snippets)`, calls `self.ask(...)`, and turns the dict into
   your type. Distrust the reply: drop out-of-range lines, cap list lengths, clamp numbers.
3. Wire it into `Swarm`, accept it as a key in `models`, and count its outcomes in `stats`.
4. Test it with `araxy.llm.ScriptedModel`, including malformed, out-of-range and hostile replies,
   and code that tries to instruct the model.

Keep each step to one question a small model can answer about one unit. If a step needs a long
explanation, it is probably two steps.

## Adding a provider

A provider is any object that satisfies `llm.ChatModel`:

- a `name` attribute;
- `complete(system, user, *, json_mode=False, max_tokens=2000, temperature=0.0) -> Completion`,
  returning the reply text and token counts (0 when unknown);
- safe to call from several threads at once;
- raises `LLMError` when the model cannot be reached or gives no usable answer, without the
  credentials in the message.

Put it in its own module (for example `llm_<name>.py`), standard library only. Nothing outside a
provider module may assume a particular vendor. A provider can be passed straight to `Swarm`, or
to `cli.main(model=...)`; making it selectable from the command line means changing `cli.py`,
whose contract reads the model configuration from the `ARAXY_*` variables. Test it without
reaching the internet and without waiting: `tests/test_llm_openai.py` runs a fake server on
127.0.0.1 and injects `sleep` so retries take no time.
