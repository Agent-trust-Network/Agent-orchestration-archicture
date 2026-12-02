"""Test package. Puts `contracts/` and `verifier/` on sys.path so the packages are imported as
`aa_contracts` and `aa_verifier`, the names every other component uses."""
import pathlib
import sys

VERIFIER_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = VERIFIER_DIR.parent
for _p in (REPO_ROOT / "contracts", VERIFIER_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
