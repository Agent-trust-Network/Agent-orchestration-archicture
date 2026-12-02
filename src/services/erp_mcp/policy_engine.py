"""The policy decision point behind one function (ADR-006): ``CedarEngine.evaluate``.

ADR-010 conditions, all enforced here:
1. Policy text is static files read once at start-up from a directory chosen by the operator.
   No method of this class accepts policy text, and nothing from a request is ever formatted into it.
2. Any evaluation error, any exception and any answer other than a clean ``Allow`` is a deny.
3. The shipped policies are permit-only; ``load`` refuses a policy set that contains ``forbid``.
"""
from __future__ import annotations

import glob
import hashlib
import importlib.metadata
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

import cedarpy

DEFAULT_POLICY_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "policy")
_ID = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")       # the only characters allowed inside an entity id
_ACTIONS = ("po.create", "po.submit", "po.cancel", "po.read")
_FORBID = re.compile(r"^\s*forbid\b", re.MULTILINE)
MAX_LONG = 2 ** 63 - 1


@dataclass(frozen=True)
class PdpResult:
    allowed: bool
    cedar_decision: str                 # what Cedar itself said: Allow, Deny, NoDecision, or "error"
    policy_ids: tuple[str, ...] = ()
    errors: tuple[str, ...] = field(default=())


def _engine_version() -> str:
    binding = importlib.metadata.version("cedarpy")
    engine = None
    dist = os.path.dirname(os.path.dirname(cedarpy.__file__))
    for sbom in glob.glob(os.path.join(dist, "cedarpy-*.dist-info", "sboms", "*")):
        try:
            with open(sbom, encoding="utf-8") as f:
                comps = {c["name"]: c["version"] for c in json.load(f).get("components", [])}
            engine = comps.get("cedar-policy") or engine
        except Exception:
            pass
    return "cedar %s (cedarpy %s)" % (engine or "version not exposed", binding)


class CedarEngine:
    def __init__(self, policy_dir: str | None = None):
        self.policy_dir = os.path.abspath(policy_dir or DEFAULT_POLICY_DIR)
        files = sorted(glob.glob(os.path.join(self.policy_dir, "*.cedar")))
        if not files:
            raise ValueError("no *.cedar files in %s" % self.policy_dir)
        parts = []
        for path in files:
            with open(path, encoding="utf-8") as f:
                parts.append(f.read())
        text = "\n".join(parts)
        if _FORBID.search(text):
            raise ValueError("policies must be permit-only (ADR-010): a forbid that errors is skipped")
        self.policy_files = tuple(os.path.basename(p) for p in files)
        self.policy_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self._policies = cedarpy.PolicySet.from_str(text)     # parsed once, reused for every decision
        self.pdp = _engine_version()

    def evaluate(self, principal_id: str, action: str, resource_id: str, resource_attrs: Mapping[str, Any],
                 context: Mapping[str, Any]) -> PdpResult:
        """Is this principal permitted this action on this purchase order? Never raises."""
        try:
            if not (_ID.match(principal_id) and _ID.match(resource_id)) or action not in _ACTIONS:
                return PdpResult(False, "error", errors=("request not representable as Cedar entities",))
            for v in resource_attrs.values():
                if type(v) is int and not -MAX_LONG <= v <= MAX_LONG:
                    return PdpResult(False, "error", errors=("integer outside Cedar's long range",))
            request = {
                "principal": 'Principal::"%s"' % principal_id,
                "action": 'Action::"%s"' % action,
                "resource": 'PurchaseOrder::"%s"' % resource_id,
                "context": dict(context),
            }
            entities = [{"uid": {"type": "PurchaseOrder", "id": resource_id}, "attrs": dict(resource_attrs), "parents": []}]
            result = cedarpy.is_authorized(request, self._policies, entities)
            decision = getattr(result.decision, "value", str(result.decision))
            errors = tuple(str(e)[:300] for e in result.diagnostics.errors)
            reasons = tuple(str(r) for r in result.diagnostics.reasons)
            allowed = decision == "Allow" and not errors and bool(reasons)
            return PdpResult(allowed, decision, reasons, errors)
        except Exception as e:  # noqa: BLE001 - any failure of the engine is a deny
            return PdpResult(False, "error", errors=("%s: %s" % (type(e).__name__, str(e)[:300]),))
