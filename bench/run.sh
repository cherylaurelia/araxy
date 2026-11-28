#!/bin/sh
# Scan every app under bench/apps with the model the ARAXY_* variables name, then score the
# reports against each app's GROUND_TRUTH.json.
#
#   usage: bench/run.sh TAG          reports and SCORE.txt go to bench/results/TAG/
#
# Set ARAXY_BASE_URL, ARAXY_MODEL and (if the server needs one) ARAXY_API_KEY first; set
# ARAXY_JUDGE_MODEL to give the judging step a stronger model, and BENCH_ARGS for extra scan
# options such as "--engine graph". A run can be interrupted and
# started again: apps that already have a report are skipped.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:?usage: bench/run.sh TAG}"
OUT="$ROOT/bench/results/$TAG"
ARAXY="${ARAXY:-$ROOT/.venv/bin/araxy}"
mkdir -p "$OUT"
cd "$ROOT" || exit 2
APPS="${BENCH_APPS:-bench/apps}"  # or bench/chains for the deep-chain set
for app in "$APPS"/*/; do
  name=$(basename "$app")
  [ -f "$app/GROUND_TRUTH.json" ] || continue
  [ -s "$OUT/$name.json" ] && continue
  # BENCH_ARGS holds extra scan options, for example "--engine graph".
  "$ARAXY" scan "$app" --format json --output "$OUT/$name.json" --trace "$OUT/$name.trace" ${BENCH_ARGS:-} \
    --max-calls "${BENCH_MAX_CALLS:-300}" --concurrency "${BENCH_CONCURRENCY:-4}" --fail-on never -q 2> "$OUT/$name.log"
  echo "$name exit=$?" >> "$OUT/progress.txt"
done
python3 -I "$ROOT/bench/score.py" "$OUT" "$ROOT/$APPS" | tee "$OUT/SCORE.txt"
