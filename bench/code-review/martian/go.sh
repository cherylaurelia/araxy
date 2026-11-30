#!/bin/sh
# usage: go.sh TAG dev|test|all MODEL [EXTRA_BODY_JSON] [-- araxy args] -- run Araxy on the benchmark PRs through OpenRouter.
M="$(cd "$(dirname "$0")" && pwd)"; TAG="$1"; WHICH="$2"; MODEL="$3"; EXTRA="${4:-}"
shift 3; [ $# -gt 0 ] && shift
[ -f "$HOME/.araxy.env" ] && . "$HOME/.araxy.env"
export ARAXY_BASE_URL=https://openrouter.ai/api/v1 ARAXY_API_KEY ARAXY_MODEL="$MODEL"
[ -n "$EXTRA" ] && [ "$EXTRA" != "-" ] && export ARAXY_EXTRA_BODY="$EXTRA"
python3 -I "$M/run_prs.py" "$TAG" "$WHICH" "$@"
