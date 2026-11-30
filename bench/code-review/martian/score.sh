#!/bin/sh
# usage: score.sh TAG [--judge MODEL] [--only dev|test|all]
M="$(cd "$(dirname "$0")" && pwd)"; TAG="$1"; shift
[ -f "$HOME/.araxy.env" ] && . "$HOME/.araxy.env"; export ARAXY_API_KEY
python3 -I "$M/judge.py" "$M/runs/$TAG" "$@"
