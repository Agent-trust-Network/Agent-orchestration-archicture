"""Agent Assurance verifier (AA-009): independent outcome verification.

Needs `aa_contracts` importable (put `contracts/` on sys.path, see contracts/README.md). If it is
not, the sibling `contracts/` directory of this repository is added as a fallback."""
try:
    import aa_contracts  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - convenience for running from a checkout
    import pathlib as _pathlib
    import sys as _sys
    _sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[2] / "contracts"))
    import aa_contracts  # noqa: F401

from . import jsonlimits, limits, reason_codes
from .a2a_observer import A2AObserver, FakeA2AObserver
from .collect import Collected
from .context import VerificationContext
from .decisions import DecisionView
from .engine import M1_WRITE_ACTIONS, EngineConfig, VerificationEngine, VerificationResult
from .grants import GrantView
from .http_source import HttpAuditSource, HttpDecisionSource, HttpGrantSource, HttpObservationSource
from .observations import A2AView, ExchangeView, UnattributedView
from .registry import ExpectedWorker, IntentRegistry, RegistryError
from .render import render_text
from .report import ReportInvariantError, build_report
from .sources import (ERP_PURCHASE_ORDERS, STAMP_FIELD, CollectionSchema, DecisionSource, EvidenceSource,
                      FakeDecisionSource, FakeGrantSource, FakeObservationSource, FakeSource, GrantSource, SourceResult)

__all__ = [
    "IntentRegistry", "RegistryError", "EvidenceSource", "SourceResult", "FakeSource", "HttpAuditSource",
    "STAMP_FIELD", "VerificationContext", "VerificationEngine", "VerificationResult", "EngineConfig",
    "Collected", "build_report", "ReportInvariantError", "render_text", "reason_codes", "limits",
    "GrantSource", "FakeGrantSource", "HttpGrantSource", "GrantView", "CollectionSchema", "ERP_PURCHASE_ORDERS",
    "M1_WRITE_ACTIONS", "jsonlimits", "DecisionSource", "FakeDecisionSource", "HttpDecisionSource", "DecisionView",
    "A2AObserver", "FakeA2AObserver", "HttpObservationSource", "FakeObservationSource", "A2AView", "ExchangeView",
    "ExpectedWorker", "UnattributedView",
]
