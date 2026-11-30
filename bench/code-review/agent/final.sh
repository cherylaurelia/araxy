#!/bin/sh
# usage: final.sh MODEL_JSON [GAPS=0|1]   Frozen pipeline on the 29 untouched PRs: merge 8 lenses, Mythos ranking, frozen calibration, judge once.
set -e
A="$(cd "$(dirname "$0")" && pwd)"; M="$(cd "$A/../martian" && pwd)"; MODEL="$1"; GAPS="${2:-0}"
LENSES="fresh-general fresh-mythos fresh-behaviour fresh-contracts fresh-siblings fresh-intent fresh-security fresh-details"
cd "$A"
python3 -I cluster.py fresh-clu8 $LENSES --model claude-opus-5-5 --v2 --jobs 6 > fresh-clu8.log
SRC=fresh-clu8
if [ "$GAPS" = 1 ]; then
  python3 -I agent_review.py fresh-gaps fresh --prompt prompts/gaps.txt --known fresh-clu8 --jobs 4 > fresh-gaps.log
  python3 -I cluster.py fresh-clu9 $LENSES fresh-gaps --model claude-opus-5-5 --v2 --jobs 6 > fresh-clu9.log
  SRC=fresh-clu9
fi
python3 -I rank.py fresh-rank fresh-$([ "$GAPS" = 1 ] && echo clu9 || echo clu8) --model claude-mythos-5-2 --effort medium --n 3 --jobs 5 > fresh-rank.log
python3 -I apply.py fresh-final fresh-rank "$MODEL" 0.3
cd "$M" && python3 -I judge.py runs/fresh-final --judge cc:claude-opus-4-5
