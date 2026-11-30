# Araxy usage reference

The README covers install and the common commands. This file has the rest.

## Model settings

`ARAXY_BASE_URL`, `ARAXY_MODEL` and `ARAXY_API_KEY` are described in the README.
`ARAXY_JUDGE_MODEL` (or `--judge-model`) puts a second model on the judging step only: the sceptic
in the line engine, the ruling in the claim graph, the checker in the bug review.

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

`ARAXY_BASE_URL=claude-code:` runs every call through the local `claude` command in print mode, so
a Claude Code login works with no API key. `ARAXY_MODEL` and `ARAXY_JUDGE_MODEL` name the models;
`ARAXY_CLAUDE_EFFORT` and `ARAXY_JUDGE_CLAUDE_EFFORT` set `--effort` (low, medium, high, xhigh or
max). The output limit is not passed, since the command has no flag for it.

## Commands, options and exit codes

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
| `--engine {line,graph,agents}` | `line` | Which security engine to use; see the [README](../README.md#how-it-works). `agents` (`pr` only) runs the agent review instead |
| `--lenses NAMES` | all but `gaps` | With `--engine agents`: the hunting agents, comma-separated |
| `--threshold F` | `0.3` | With `--engine agents`: post defects whose calibrated probability is at least F |
| `--weights FILE` | shipped | With `--engine agents`: a different posting model |
| `--graph FILE` | | With `--engine graph`: write the claim graph as JSON |
| `--review {security,bugs,all}` | `security` | What to look for; `bugs` and `all` need `araxy pr` |
| `--about TEXT` | | `pr`: the pull request's title, for the bug reviewers |
| `--max-comments N` | `5` | `pr` with `--review bugs` or `all`: report at most N defects |
| `--strong` | | `pr` with `--review bugs` or `all`: settings for a capable model: whole changed files, the rest of the pull request, callers and callees as context, up to 10 suspicions per file |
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

## CVE benchmark (`araxy bench`)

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
