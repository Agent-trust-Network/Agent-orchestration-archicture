"""Test package. Puts `contracts/` on sys.path so the package is imported as `aa_contracts`,
the same name every other component uses."""
import pathlib
import sys

CONTRACTS_DIR = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = CONTRACTS_DIR / "fixtures"
SCHEMA_PATH = CONTRACTS_DIR / "assurance-contracts.schema.json"

if str(CONTRACTS_DIR) not in sys.path:
    sys.path.insert(0, str(CONTRACTS_DIR))


def fixture_files(kind):
    """Yield (def_name, path) for fixtures/<kind>/<DefName>[.<variant>].json."""
    for path in sorted((FIXTURES / kind).glob("*.json")):
        yield path.name.split(".")[0], path
