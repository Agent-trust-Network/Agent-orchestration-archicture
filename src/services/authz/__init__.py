"""Simulated authorization server (ticket AA-008). A labelled simulator, not an identity provider.

HTTP API: docs/architecture/01-interfaces.md section 1. See README.md in this directory.
"""
import os as _os
import sys as _sys

_CONTRACTS = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))), "contracts")
if _CONTRACTS not in _sys.path:
    _sys.path.insert(0, _CONTRACTS)  # contracts/README.md: import the package as ``aa_contracts`` only

from .core import ISSUER, MAX_TOKEN_TTL_S, AuthzCore, AuthzError, ManualClock, token_fingerprint  # noqa: E402
from .narrowing import KNOWN_CONSTRAINTS, check_narrowing  # noqa: E402
from .server import AuthzServer  # noqa: E402

__all__ = ["ISSUER", "MAX_TOKEN_TTL_S", "AuthzCore", "AuthzError", "AuthzServer", "KNOWN_CONSTRAINTS", "ManualClock",
           "check_narrowing", "token_fingerprint"]
