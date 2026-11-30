#!/bin/sh
# usage: fetch_data.sh   Download the benchmark's answer key and per-tool results from
# withmartian/code-review-benchmark (MIT licence) at the commit these results were scored against.
set -e
M="$(cd "$(dirname "$0")" && pwd)"
SHA=23a35d0d64f7de5a68e5679da08414e0edacea9b
RAW="https://raw.githubusercontent.com/withmartian/code-review-benchmark/$SHA/offline"
mkdir -p "$M/data/offline/golden_comments"
for f in cal_dot_com discourse grafana keycloak sentry; do
  curl -fsSL -o "$M/data/offline/golden_comments/$f.json" "$RAW/golden_comments/$f.json"
done
curl -fsSL -o "$M/data/dashboard.json" "$RAW/analysis/benchmark_dashboard.json"
echo "fetched into $M/data"
