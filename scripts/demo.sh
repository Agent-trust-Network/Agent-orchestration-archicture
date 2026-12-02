#!/usr/bin/env bash
# Runs demo scenarios on the real local components (loopback only, no accounts, no model).
# Usage: scripts/demo.sh [SCENARIO ...]   (default: honest, then claims-done-did-nothing)
# Exit code 0 means the commands ran. It says nothing about what the reports conclude.
set -euo pipefail
cd "$(dirname "$0")/../src"
if [ "$#" -eq 0 ]; then set -- honest claims-done-did-nothing; fi
for scenario in "$@"; do
  .venv/bin/python -m cli demo "$scenario"
done
