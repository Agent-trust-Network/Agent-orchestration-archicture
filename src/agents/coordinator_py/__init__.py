"""Coordinator agent (AA-006). Puts `contracts/` on sys.path so the shared records import as `aa_contracts`."""
import sys
from pathlib import Path

_contracts = str(Path(__file__).resolve().parents[2] / "contracts")
if _contracts not in sys.path:
    sys.path.insert(0, _contracts)
