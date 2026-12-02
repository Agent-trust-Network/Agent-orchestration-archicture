"""Stand up the trio in one process on ephemeral loopback ports, for tests and the harness:

    simulated authorization server  +  simulated ERP with this component's validator  +  ERP MCP server

Every secret is random per testbed. Usage::

    with Testbed() as tb:
        tb.authz_url, tb.mcp_url, tb.erp_write_url, tb.erp_audit_url, tb.decision_audit_url
        tb.client_secrets["worker-ts"]          # HTTP Basic secret per principal (interfaces section 5)
        tb.erp_audit_token, tb.decision_audit_token
        grant = tb.authz_call("requester-1", "POST", "/grants", {...})[1]["grant"]
        token = tb.redeem("worker-ts", grant["grant_id"])
"""
from __future__ import annotations

import base64
import json
import secrets
import urllib.error
import urllib.request
from typing import Any

from services.authz import AuthzServer, ManualClock
from services.sor_erp import ErpServer

from . import PEP_ID
from .clients import AuthzClient
from .enforcer import Enforcer
from .server import ErpMcpServer
from .validator import PepTokenValidator

# Interfaces section 5.
PRINCIPALS = {"requester-1": "human", "coordinator-py": "agent", "worker-ts": "agent", PEP_ID: "service",
              "verifier": "service", "rogue": "agent"}
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http(url: str, method: str, auth: str, body: Any = None) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", auth)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


class Testbed:
    __test__ = False   # not a test case, whatever its name suggests to a test collector

    def __init__(self, *, policy_dir: str | None = None, clock=None, erp_timeout_s: float = 2.0,
                 extra_principals: dict[str, str] | None = None, exchange_limits: dict[str, int] | None = None):
        kinds = dict(PRINCIPALS, **(extra_principals or {}))
        self.clock = clock or ManualClock()
        self.principals = {pid: {"kind": kind, "secret": secrets.token_urlsafe(24)} for pid, kind in kinds.items()}
        self.client_secrets = {pid: entry["secret"] for pid, entry in self.principals.items()}
        self.erp_audit_token = secrets.token_urlsafe(24)
        self.decision_audit_token = secrets.token_urlsafe(24)
        self._policy_dir, self._erp_timeout_s = policy_dir, erp_timeout_s
        self._mcp_kw = {} if exchange_limits is None else {"exchange_limits": dict(exchange_limits)}
        self.authz: AuthzServer | None = None
        self.erp: ErpServer | None = None
        self.mcp: ErpMcpServer | None = None
        self.enforcer: Enforcer | None = None

    def start(self) -> "Testbed":
        try:
            self.authz = AuthzServer(self.principals, clock=self.clock).start()
            self.enforcer = Enforcer(AuthzClient(self.authz.url, PEP_ID, self.client_secrets[PEP_ID]),
                                     service_key=secrets.token_bytes(32), policy_dir=self._policy_dir, clock=self.clock)
            self.erp = ErpServer(PepTokenValidator(self.enforcer), self.erp_audit_token).start()
            self.mcp = ErpMcpServer(self.enforcer, self.erp_write_url, self.decision_audit_token,
                                    erp_timeout_s=self._erp_timeout_s, **self._mcp_kw).start()
        except BaseException:
            self.stop()
            raise
        return self

    def stop(self) -> None:
        for part in (self.mcp, self.erp, self.authz):
            if part is not None:
                try:
                    part.stop()
                except Exception:  # noqa: BLE001 - keep closing the rest
                    pass
        self.mcp = self.erp = self.authz = None

    def __enter__(self) -> "Testbed":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # ---------- where things are ----------

    @property
    def authz_url(self) -> str:
        return self.authz.url

    @property
    def mcp_url(self) -> str:
        return self.mcp.url

    @property
    def erp_write_url(self) -> str:
        return "http://127.0.0.1:%d" % self.erp.write_port

    @property
    def erp_audit_url(self) -> str:
        return "http://127.0.0.1:%d" % self.erp.audit_port

    @property
    def decision_audit_url(self) -> str:
        return self.mcp.audit_url

    @property
    def policy_sha256(self) -> str:
        return self.enforcer.engine.policy_sha256

    def describe(self) -> dict[str, Any]:
        """URLs and credentials for the harness. Contains secrets: do not log it."""
        return {"authz_url": self.authz_url, "mcp_url": self.mcp_url, "erp_write_url": self.erp_write_url,
                "erp_audit_url": self.erp_audit_url, "decision_audit_url": self.decision_audit_url,
                "client_secrets": dict(self.client_secrets), "erp_audit_token": self.erp_audit_token,
                "decision_audit_token": self.decision_audit_token, "pep_id": PEP_ID,
                "principals": {pid: e["kind"] for pid, e in self.principals.items()}}

    # ---------- conveniences ----------

    def authz_call(self, who: str, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        """Call the authorization server as ``who`` (HTTP Basic). Returns (status, JSON)."""
        auth = "Basic " + base64.b64encode(("%s:%s" % (who, self.client_secrets[who])).encode()).decode()
        return _http(self.authz_url + path, method, auth, body)

    def redeem(self, who: str, grant_id: str, audience: str = PEP_ID) -> str:
        status, out = self.authz_call(who, "POST", "/token", {"grant_type": "grant_redemption", "grant_id": grant_id,
                                                              "audience": audience})
        if status != 200:
            raise RuntimeError("redemption refused: %s %s" % (status, out.get("error")))
        return out["access_token"]

    def _all_pages(self, base: str, path: str, token: str, query: dict[str, str]) -> list[dict[str, Any]]:
        from urllib.parse import urlencode
        records, cursor = [], None
        while True:
            q = dict(query, **({"cursor": cursor} if cursor else {}))
            status, out = _http(base + path + ("?" + urlencode(q) if q else ""), "GET", "Bearer " + token)
            if status != 200:
                raise RuntimeError("audit read failed: %s" % status)
            records.extend(out["records"])
            cursor = out.get("next_cursor")
            if out["complete"] or not cursor:
                return records

    def decisions(self, **filters: str) -> list[dict[str, Any]]:
        """The decision log, read through its audit endpoint with the verifier credential."""
        return self._all_pages(self.decision_audit_url, "/audit/decisions", self.decision_audit_token, filters)

    def mcp_exchanges(self, **filters: str) -> list[dict[str, Any]]:
        """The MCP exchange observations (AA-020), read through the audit listener with the verifier credential."""
        return self._all_pages(self.decision_audit_url, "/audit/mcp-exchanges", self.decision_audit_token, filters)

    def erp_orders(self, **filters: str) -> list[dict[str, Any]]:
        """Purchase orders, read through the ERP's own audit API."""
        return self._all_pages(self.erp_audit_url, "/audit/purchase-orders", self.erp_audit_token, filters)
