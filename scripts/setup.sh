#!/usr/bin/env bash
# Installs the pinned dependencies of the source snapshot under src/.
# Needs: Python 3.13+, uv, Node 24+ with npm. Network is used for this step only.
set -euo pipefail
# Use a Python the reader already has; do not let uv download an interpreter.
export UV_PYTHON_DOWNLOADS=never
cd "$(dirname "$0")/../src"
uv sync --frozen
(cd agents/worker_ts && npm ci --ignore-scripts)
.venv/bin/python -m cli check
