"""Shared helpers for the authorization server tests: a tiny HTTP client and a standard set of principals."""
from __future__ import annotations

import base64
import json
import secrets
import urllib.error
import urllib.request

from services.authz import AuthzServer, ManualClock

KINDS = {"requester-1": "human", "requester-2": "human", "coordinator-py": "agent", "worker-ts": "agent",
         "erp-mcp": "service", "verifier": "service", "rogue": "agent"}
CREATE = {"action": "po.create", "resource_type": "purchase_order",
          "constraints": {"vendor_in": ["V-100", "V-200"], "max_amount_minor": 50000}}
SUBMIT = {"action": "po.submit", "resource_type": "purchase_order"}
READ = {"action": "po.read", "resource_type": "purchase_order"}


def make_principals() -> dict:
    return {pid: {"kind": kind, "secret": secrets.token_urlsafe(24)} for pid, kind in KINDS.items()}


def call(url: str, method: str, path: str, client_id: str | None, secret: str | None, body=None):
    """Returns (status, parsed JSON body)."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if client_id is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(("%s:%s" % (client_id, secret)).encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


class AuthzCase:
    """Mixin: one server per test, with a manual clock."""

    def setUp(self):
        self.principals = make_principals()
        self.clock = ManualClock()
        self.server = AuthzServer(self.principals, clock=self.clock).start()
        self.addCleanup(self.server.stop)

    def as_(self, who: str, method: str, path: str, body=None):
        return call(self.server.url, method, path, who, self.principals[who]["secret"], body)

    def root(self, **over):
        body = {"task_id": "task-1", "delegate": "coordinator-py", "audience": "erp-mcp",
                "permitted_actions": [CREATE, SUBMIT, READ], "max_calls": 5, "ttl_s": 600}
        who = over.pop("_as", "requester-1")
        body.update(over)
        status, out = self.as_(who, "POST", "/grants", body)
        assert status == 201, (status, out)
        return out["grant"]

    def child(self, parent_id: str, **over):
        """Returns (status, body) for a child grant minted by the coordinator unless ``_as`` says otherwise."""
        who = over.pop("_as", "coordinator-py")
        body = {"task_id": "task-1", "delegate": "worker-ts", "audience": "erp-mcp",
                "permitted_actions": [{"action": "po.create", "resource_type": "purchase_order",
                                       "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000}}, SUBMIT],
                "max_calls": 3, "ttl_s": 300, "parent_grant_id": parent_id}
        body.update(over)
        body = {k: v for k, v in body.items() if v is not ...}
        return self.as_(who, "POST", "/grants", body)

    def events(self, name: str) -> list:
        return [e for e in self.server.events() if e["event"] == name]
