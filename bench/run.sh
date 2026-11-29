#!/bin/sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:?usage: bench/run.sh TAG}"
OUT="$ROOT/bench/results/$TAG"
ARAXY="${ARAXY:-$ROOT/.venv/bin/araxy}"
mkdir -p "$OUT"
cd "$ROOT" || exit 2
APPS="${BENCH_APPS:-bench/apps}"
for app in "$APPS"/*/; do
  name=$(basename "$app")
  [ -f "$app/GROUND_TRUTH.json" ] || continue
  [ -s "$OUT/$name.json" ] && continue
  "$ARAXY" scan "$app" --format json --output "$OUT/$name.json" --trace "$OUT/$name.trace" ${BENCH_ARGS:-} \
    --max-calls "${BENCH_MAX_CALLS:-300}" --concurrency "${BENCH_CONCURRENCY:-4}" --fail-on never -q 2> "$OUT/$name.log"
  echo "$name exit=$?" >> "$OUT/progress.txt"
done
python3 -I "$ROOT/bench/score.py" "$OUT" "$ROOT/$APPS" | tee "$OUT/SCORE.txt"
