"""The ERP's ``TokenValidator`` (the plug point in services/sor_erp/auth.py), implemented here.

Two kinds of bearer token reach the ERP write API:

* a **worker token** presented directly (a bypass attempt, or a legitimate direct caller): it goes
  through ``Enforcer.authorize`` exactly like an MCP tool call - introspection, grant checks,
  Cedar, call counting - and one ``PolicyDecision`` is written, with ``context.path = "erp_direct"``;
* the **enforcement point's own context** (``pepctx.…``, see pep_context.py): accepted only if its
  MAC verifies under the service key and it matches the request. The decision for that call was
  already written by the MCP server, so none is added. A context that fails is refused and a deny
  decision is written.

Anything else, and any error, is a refusal. The ERP takes the record stamps only from the
``CallerContext`` returned here.
"""
from __future__ import annotations

import os
from typing import Any, Mapping

from services.sor_erp.auth import ACTIONS, CallerContext, Denied, TokenValidator

from . import PEP_ID
from . import reasons as R
from .clients import AuthzClient
from .decision_log import DecisionAuditServer
from .enforcer import UNAUTHENTICATED, Enforcer
from .pep_context import ContextRefused, looks_like_context


class PepTokenValidator(TokenValidator):
    def __init__(self, enforcer: Enforcer):
        self.enforcer = enforcer

    def validate(self, token: str, action: str, resource: Mapping[str, Any]) -> CallerContext:
        if action not in ACTIONS or not isinstance(resource, Mapping):
            raise Denied("unrouted", status=403)
        if isinstance(token, str) and looks_like_context(token):
            return self._own_channel(token, action, resource)
        po_id = resource.get("po_id")
        if action == "po.create":
            outcome = self.enforcer.authorize(token, action, path="erp_direct", create=resource)
        else:
            # The ERP has already read the order; ``exists`` says whether there is one.
            outcome = self.enforcer.authorize(token, action, path="erp_direct", po_id=po_id,
                                              lookup=lambda caller: dict(resource) if resource.get("exists") else None)
        if not outcome.allowed:
            raise Denied(outcome.reason_codes[0], status=401 if outcome.stage == R.TOKEN_VALIDATION else 403)
        return CallerContext(**outcome.caller)

    def _own_channel(self, token: str, action: str, resource: Mapping[str, Any]) -> CallerContext:
        try:
            caller = self.enforcer.verify_context(token, action, resource)
        except ContextRefused as refused:
            codes = [R.PEP_CONTEXT_INVALID] + ([R.PEP_CONTEXT_REPLAYED] if refused.replayed else [])
            detail = refused.why
        except Exception as e:  # noqa: BLE001
            codes, detail = [R.PEP_CONTEXT_INVALID], type(e).__name__
        else:
            return CallerContext(**caller)
        # Nothing inside a refused context is believed, so the decision names no grant, task or principal from it.
        shown = {"type": "purchase_order", "po_id": resource.get("po_id") if isinstance(resource.get("po_id"), str) else None}
        self.enforcer.record(decision="deny", stage=R.TOKEN_VALIDATION, codes=codes, action=action,
                             principal=UNAUTHENTICATED, grant_id=None, task_id=None, resource=shown,
                             context={"path": "erp_direct", "token_fp": _fp(token), "detail": detail,
                                      "write": action != "po.read"})
        raise Denied(R.PEP_CONTEXT_INVALID, status=401)


def _fp(token: str) -> str:
    from .enforcer import token_fingerprint
    return token_fingerprint(token)


_AUDIT_SERVERS: list[DecisionAuditServer] = []   # keeps the optional listener of ``from_env`` alive


def from_env() -> PepTokenValidator:
    """Factory for ``python3 -m services.sor_erp --validator services.erp_mcp.validator:from_env``.

    Environment (secrets never on the command line):
      AA_AUTHZ_URL             base URL of the authorization server (loopback)
      AA_PEP_CLIENT_SECRET     the enforcement point's client secret there
      AA_PEP_SERVICE_KEY       hex, at least 32 bytes; must equal the MCP server's key, or its calls are refused
      AA_PEP_CLIENT_ID         default "erp-mcp"
      AA_POLICY_DIR            default: the repository's policy/ directory
      AA_DECISION_AUDIT_TOKEN  with AA_DECISION_AUDIT_PORT: serve this process's decision log (verifier credential)
    In this split deployment the ERP process and the MCP server process each keep their own
    decision log; the verifier must read both. The in-process testbed shares one.
    """
    env = os.environ
    missing = [k for k in ("AA_AUTHZ_URL", "AA_PEP_CLIENT_SECRET", "AA_PEP_SERVICE_KEY") if not env.get(k)]
    if missing:
        raise RuntimeError("missing environment: %s" % ", ".join(missing))
    pep_id = env.get("AA_PEP_CLIENT_ID", PEP_ID)
    enforcer = Enforcer(AuthzClient(env["AA_AUTHZ_URL"], pep_id, env["AA_PEP_CLIENT_SECRET"]),
                        service_key=bytes.fromhex(env["AA_PEP_SERVICE_KEY"]), policy_dir=env.get("AA_POLICY_DIR") or None,
                        pep_id=pep_id)
    if env.get("AA_DECISION_AUDIT_PORT") and env.get("AA_DECISION_AUDIT_TOKEN"):
        server = DecisionAuditServer(enforcer.log, env["AA_DECISION_AUDIT_TOKEN"], enforcer.clock,
                                     port=int(env["AA_DECISION_AUDIT_PORT"]), daemon=True)   # must not keep the ERP process alive
        server.start()
        _AUDIT_SERVERS.append(server)
    return PepTokenValidator(enforcer)
