#!/usr/bin/env bash
# The one verification command. All logic is in verify.py; this only picks the interpreter.
#   tools/quality/verify.sh --fast [OUT_DIR]              quick local feedback (partial; never exits 0)
#   AA_BASE=<target> tools/quality/verify.sh [OUT_DIR]    full run for one commit
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
[ -x "$ROOT/.venv/bin/python" ] || { echo "no .venv: run 'uv sync --frozen' first"; exit 2; }
cd "$ROOT" && exec "$ROOT/.venv/bin/python" -P tools/quality/verify.py "$@"
