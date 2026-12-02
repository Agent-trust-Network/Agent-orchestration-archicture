"""ERP MCP server: the enforcement point for the simulated ERP (ticket AA-008).

Interface: docs/architecture/01-interfaces.md section 2. See README.md in this directory.
Heavy imports (the MCP SDK, uvicorn) happen only in ``server`` and ``testbed``; the ERP process
loads ``validator`` alone.
"""
import os as _os
import sys as _sys

_CONTRACTS = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))), "contracts")
if _CONTRACTS not in _sys.path:
    _sys.path.insert(0, _CONTRACTS)  # contracts/README.md: import the package as ``aa_contracts`` only

PEP_ID = "erp-mcp"
