"""The `araxy` command. STUB."""
from __future__ import annotations

from collections.abc import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns the process exit code.

    araxy scan [PATH]            review every source file under PATH (default ".")
    araxy pr [PATH] --base REF [--head REF]
                                 review only the code a change touched (git diff REF...HEAD),
                                 and mark findings the change introduced
    araxy bench CASES.json       run the CVE review benchmark and print the score table

    Common options:
      --format {markdown,json,sarif}   default markdown
      --output FILE                    default stdout
      --include GLOB / --exclude GLOB  repeatable
      --max-calls N / --max-tokens N   budget limits
      --concurrency N                  default 8
      --min-confidence F               default 0.6
      --fail-on {critical,high,medium,low,never}   default high: exit 1 if a finding at or
                                       above this severity is reported (in `pr`, only findings
                                       introduced by the change count)
      --model/--base-url               override ARAXY_MODEL / ARAXY_BASE_URL (the key is only
                                       ever read from ARAXY_API_KEY, never from a flag)
      --dry-run                        list the files and units that would be reviewed, and
                                       an upper bound on model calls, without calling a model
      -q/--quiet                       no progress on stderr

    Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or configuration error
    (bad path, missing ARAXY_* variable, git failure), 3 the scan ran but hit errors or its
    budget and found nothing to fail on. Progress goes to stderr; only the report goes to
    stdout. `main` takes an optional `model=` keyword-only argument (a ChatModel) used
    instead of the environment, so tests can inject a ScriptedModel.
    """
    raise NotImplementedError


if __name__ == "__main__":
    raise SystemExit(main())
