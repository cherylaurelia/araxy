#!/bin/sh
# Scan every app under bench/apps with the model the ARAXY_* variables name, then score the
# reports against each app's GROUND_TRUTH.json.
#
#   usage: bench/run.sh TAG          reports and SCORE.txt go to bench/results/TAG/
#
# Set ARAXY_BASE_URL, ARAXY_MODEL and (if the server needs one) ARAXY_API_KEY first; set
# ARAXY_JUDGE_MODEL to give the sceptic step a stronger model. A run can be interrupted and
# started again: apps that already have a report are skipped.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:?usage: bench/run.sh TAG}"
OUT="$ROOT/bench/results/$TAG"
ARAXY="${ARAXY:-$ROOT/.venv/bin/araxy}"
mkdir -p "$OUT"
cd "$ROOT" || exit 2
for app in bench/apps/*/; do
  name=$(basename "$app")
  [ -f "$app/GROUND_TRUTH.json" ] || continue
  [ -s "$OUT/$name.json" ] && continue
  "$ARAXY" scan "$app" --format json --output "$OUT/$name.json" \
    --max-calls "${BENCH_MAX_CALLS:-300}" --concurrency "${BENCH_CONCURRENCY:-4}" --fail-on never -q 2> "$OUT/$name.log"
  echo "$name exit=$?" >> "$OUT/progress.txt"
done
python3 -I "$ROOT/bench/score.py" "$OUT" "$ROOT/bench/apps" | tee "$OUT/SCORE.txt"
