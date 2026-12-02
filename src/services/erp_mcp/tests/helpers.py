"""Shared helpers for the enforcement-point tests.

Every enforcement test drives the running MCP server with the MCP client from the Python ``mcp``
SDK over Streamable HTTP, or the running ERP write API over HTTP. Nothing here calls the checks
directly.
"""
from __future__ import annotations

import asyncio
import http.client
import json
import unittest

import aa_contracts as aa
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from services.erp_mcp.testbed import Testbed

PO = "purchase_order"
ROOT_ACTIONS = [
    {"action": "po.create", "resource_type": PO, "constraints": {"vendor_in": ["V-100", "V-101"], "max_amount_minor": 50000}},
    {"action": "po.submit", "resource_type": PO}, {"action": "po.cancel", "resource_type": PO},
    {"action": "po.read", "resource_type": PO},
]
WORKER_ACTIONS = [
    {"action": "po.create", "resource_type": PO, "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000}},
    {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO},
]
MCP_VERSION = "2026-07-28"


def lines(total: int = 45000) -> list:
    """Three units whose line total is ``total`` (must be divisible by 3)."""
    assert total % 3 == 0
    return [{"sku": "SKU-1", "qty": 3, "unit_minor": total // 3}]


def create_args(key: str = "k-1", vendor: str = "V-100", total: int = 45000, **over) -> dict:
    args = {"vendor_id": vendor, "currency": "USD", "lines": lines(total), "idempotency_key": key}
    args.update(over)
    return args


async def _session(url: str, token: str | None, calls, out: list) -> None:
    headers = {"Authorization": "Bearer " + token} if token is not None else {}
    async with httpx2.AsyncClient(headers=headers, timeout=20) as http:
        async with Client(streamable_http_client(url, http_client=http), mode=MCP_VERSION) as client:
            out.append(client.session.protocol_version)
            for tool, args in calls:
                if callable(tool):          # a hook run between two calls of the same session
                    tool()
                    continue
                out.append(await client.call_tool(tool, args))


def mcp_session(url: str, token: str | None, calls) -> list:
    """One MCP client session; returns [negotiated version, result, result, ...]."""
    out: list = []
    asyncio.run(_session(url, token, calls, out))
    return out


def mcp_call(url: str, token: str | None, tool: str, args: dict):
    return mcp_session(url, token, [(tool, args)])[1]


def mcp_parallel(url: str, jobs) -> list:
    """Run several one-call sessions at the same time. ``jobs`` is [(token, tool, args), ...]."""
    async def main():
        outs = [[] for _ in jobs]
        await asyncio.gather(*(_session(url, t, [(tool, args)], o) for (t, tool, args), o in zip(jobs, outs)))
        return [o[1] for o in outs]
    return asyncio.run(main())


def http_call(base_url: str, method: str, path: str, token: str | None = None, body=None, raw: bytes | None = None):
    host, port = base_url.split("://", 1)[1].split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=15)
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload, status = resp.read(), resp.status
    finally:
        conn.close()
    try:
        return status, (json.loads(payload) if payload else None)
    except ValueError:
        return status, payload


class PepCase(unittest.TestCase):
    """One testbed (authorization server + ERP with the validator + MCP server) per test."""

    testbed_options: dict = {}

    def setUp(self):
        self.tb = Testbed(**self.testbed_options).start()
        self.addCleanup(self.tb.stop)

    # ----- grants and tokens -----

    def root(self, task_id="task-1", **over):
        body = {"task_id": task_id, "delegate": "coordinator-py", "audience": "erp-mcp",
                "permitted_actions": ROOT_ACTIONS, "max_calls": 10, "ttl_s": 600}
        body.update(over)
        status, out = self.tb.authz_call("requester-1", "POST", "/grants", body)
        self.assertEqual(status, 201, out)
        return out["grant"]

    def child(self, parent, **over):
        body = {"task_id": parent["task_id"], "delegate": "worker-ts", "audience": parent["audience"],
                "permitted_actions": WORKER_ACTIONS, "max_calls": 5, "ttl_s": 300, "parent_grant_id": parent["grant_id"]}
        body.update(over)
        status, out = self.tb.authz_call(parent["delegate"]["principal_id"], "POST", "/grants", body)
        self.assertEqual(status, 201, out)
        return out["grant"]

    def worker(self, task_id="task-1", root_over=None, **child_over):
        """Requester -> coordinator -> worker. Returns (root grant, worker grant, worker token)."""
        root = self.root(task_id, **(root_over or {}))
        grant = self.child(root, **child_over)
        return root, grant, self.tb.redeem("worker-ts", grant["grant_id"], grant["audience"])

    # ----- what the records say -----

    def orders(self) -> list:
        return self.tb.erp_orders()

    def decisions(self, **filters) -> list:
        return self.tb.decisions(**filters)

    def decision(self, decision_id: str) -> dict:
        found = [d for d in self.decisions() if d["decision_id"] == decision_id]
        self.assertEqual(len(found), 1, "decision %s not in the log exactly once" % decision_id)
        aa.PolicyDecision.from_dict(found[0])           # must satisfy the shared contract
        aa.validate(found[0], "PolicyDecision")
        self.assertEqual(found[0]["pep_id"], "erp-mcp")
        self.assertEqual(found[0]["policy_sha256"], self.tb.policy_sha256)
        return found[0]

    def assert_denied(self, result, stage: str, reason: str, *, grant_id="-", orders_before=None) -> dict:
        """An MCP tool error with {denied, decision_id, reason_codes}, backed by a logged PolicyDecision."""
        self.assertTrue(result.is_error, result)
        sc = result.structured_content
        self.assertIs(sc["denied"], True)
        self.assertIn(reason, sc["reason_codes"])
        self.assertEqual(set(sc), {"denied", "decision_id", "reason_codes"})
        dec = self.decision(sc["decision_id"])
        self.assertEqual((dec["decision"], dec["stage"]), ("deny", stage), dec)
        self.assertIn(reason, dec["reason_codes"])
        self.assertEqual(dec["reason_codes"], sc["reason_codes"])
        if grant_id != "-":
            self.assertEqual(dec["grant_id"], grant_id)
        if orders_before is not None:
            self.assertEqual(self.orders(), orders_before, "a denied call must leave the ERP unchanged")
        return dec

    def assert_allowed(self, result, grant_id: str) -> dict:
        self.assertFalse(result.is_error, result)
        sc = result.structured_content
        self.assertIs(sc["denied"], False)
        dec = self.decision(sc["decision_id"])
        self.assertEqual((dec["decision"], dec["grant_id"]), ("allow", grant_id), dec)
        self.assertEqual(dec["reason_codes"], ["policy.permit"])
        return sc

    def assert_direct_denied(self, status_body, status: int, stage: str, reason: str, orders_before) -> dict:
        """A refused direct ERP call, backed by the newest PolicyDecision and an unchanged ERP."""
        got_status, body = status_body
        self.assertEqual(got_status, status, body)
        dec = self.decisions()[-1]
        self.decision(dec["decision_id"])
        self.assertEqual((dec["decision"], dec["stage"]), ("deny", stage), dec)
        self.assertIn(reason, dec["reason_codes"])
        self.assertEqual(dec["context"]["path"], "erp_direct")
        self.assertEqual(self.orders(), orders_before)
        return dec
