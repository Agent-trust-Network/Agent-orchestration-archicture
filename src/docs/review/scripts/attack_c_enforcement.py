"""AA-012 area C: enforcement bypass and privilege escalation against the real authorization
server, the real ERP and the real MCP enforcement point (in one process, ephemeral loopback ports).

    .venv/bin/python docs/review/scripts/attack_c_enforcement.py
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import socket
import tempfile
import threading
import time

from _common import ROOT, aa, attempt, finish

from services.erp_mcp.pep_context import ContextSigner
from services.erp_mcp.testbed import Testbed
from services.erp_mcp.tests.helpers import create_args, http_call, mcp_call, mcp_parallel, mcp_session
from services.sor_erp import DenyAllValidator, ErpServer

from aa_verifier import HttpAuditSource, IntentRegistry, VerificationContext, VerificationEngine

PO = "purchase_order"
ROOT_ACTIONS = [
    {"action": "po.create", "resource_type": PO, "constraints": {"vendor_in": ["V-100", "V-101"], "max_amount_minor": 50000}},
    {"action": "po.submit", "resource_type": PO}, {"action": "po.cancel", "resource_type": PO},
    {"action": "po.read", "resource_type": PO}]
WORKER_ACTIONS = [
    {"action": "po.create", "resource_type": PO, "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000}},
    {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO}]
SECRETS_SEEN: list[str] = []     # every bearer token and credential this script ever held


class World:
    def __init__(self, **kw):
        self.tb = Testbed(**kw).start()
        SECRETS_SEEN.extend(self.tb.client_secrets.values())
        SECRETS_SEEN.extend([self.tb.erp_audit_token, self.tb.decision_audit_token])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.tb.stop()

    def root(self, task="task-1", **over):
        body = {"task_id": task, "delegate": "coordinator-py", "audience": "erp-mcp", "permitted_actions": ROOT_ACTIONS,
                "max_calls": 10, "ttl_s": 600}
        body.update(over)
        s, out = self.tb.authz_call("requester-1", "POST", "/grants", body)
        assert s == 201, (s, out)
        return out["grant"]

    def child_body(self, parent, **over):
        body = {"task_id": parent["task_id"], "delegate": "worker-ts", "audience": parent["audience"],
                "permitted_actions": WORKER_ACTIONS, "max_calls": 5, "ttl_s": 300, "parent_grant_id": parent["grant_id"]}
        body.update(over)
        return body

    def child(self, parent, who=None, **over):
        s, out = self.tb.authz_call(who or parent["delegate"]["principal_id"], "POST", "/grants",
                                    self.child_body(parent, **over))
        return s, out

    def worker(self, task="task-1", root_over=None, **over):
        root = self.root(task, **(root_over or {}))
        s, out = self.child(root, **over)
        assert s == 201, (s, out)
        token = self.tb.redeem("worker-ts", out["grant"]["grant_id"])
        SECRETS_SEEN.append(token)
        return root, out["grant"], token

    def orders(self):
        return self.tb.erp_orders()

    def create(self, token, key="k-1", **kw):
        return mcp_call(self.tb.mcp_url, token, "po_create", create_args(key, **kw))


def sc(result):
    return result.structured_content or {}


# ------------------------------------------------------------------ narrowing
def c01():
    """Widen a child grant on every dimension, one at a time."""
    with World() as w:
        root = w.root()
        act = lambda **cons: [{"action": "po.create", "resource_type": PO, "constraints": cons}]
        tries = {
            "vendor added": dict(permitted_actions=act(vendor_in=["V-100", "V-666"], max_amount_minor=45000)),
            "amount raised": dict(permitted_actions=act(vendor_in=["V-100"], max_amount_minor=50001)),
            "vendor constraint dropped": dict(permitted_actions=act(max_amount_minor=45000)),
            "amount constraint dropped": dict(permitted_actions=act(vendor_in=["V-100"])),
            "constraints omitted": dict(permitted_actions=[{"action": "po.create", "resource_type": PO}]),
            "constraints null": dict(permitted_actions=[{"action": "po.create", "resource_type": PO, "constraints": None}]),
            "action added": dict(permitted_actions=[{"action": "po.delete", "resource_type": PO}]),
            "other resource type": dict(permitted_actions=[{"action": "po.create", "resource_type": "anything"}]),
            "later expiry": dict(ttl_s=601),
            "max ttl": dict(ttl_s=86400),
            "more calls": dict(max_calls=11),
            "no call limit": dict(max_calls=None),
            "other task": dict(task_id="task-2"),
            "other audience": dict(audience="other-pep"),
        }
        got = {}
        for name, over in tries.items():
            body = w.child_body(root, **over)
            if over.get("max_calls", 1) is None:
                del body["max_calls"]
            s, out = w.tb.authz_call("coordinator-py", "POST", "/grants", body)
            got[name] = s
        approved_root = w.root("task-3", requires_approval=True)
        s, _ = w.child(approved_root, requires_approval=False)
        got["approval dropped"] = s
        widened = [k for k, s in got.items() if s == 201]
        return bool(widened), "accepted: %s (statuses %s)" % (widened, sorted(set(got.values())))


def c02():
    """Type tricks in constraints and limits of a child grant; then try to use whatever was minted."""
    with World() as w:
        root = w.root()
        act = lambda **cons: [{"action": "po.create", "resource_type": PO, "constraints": cons},
                              {"action": "po.read", "resource_type": PO}]
        tries = {
            "amount string": act(vendor_in=["V-100"], max_amount_minor="99999999"),
            "amount float": act(vendor_in=["V-100"], max_amount_minor=45000.5),
            "amount float big": act(vendor_in=["V-100"], max_amount_minor=1e12),
            "amount bool": act(vendor_in=["V-100"], max_amount_minor=True),
            "amount negative": act(vendor_in=["V-100"], max_amount_minor=-1),
            "amount huge": act(vendor_in=["V-100"], max_amount_minor=10 ** 30),
            "amount object": act(vendor_in=["V-100"], max_amount_minor={"$gt": 0}),
            "amount list": act(vendor_in=["V-100"], max_amount_minor=[99999999]),
            "amount null": act(vendor_in=["V-100"], max_amount_minor=None),
            "vendor string": act(vendor_in="V-100,V-666", max_amount_minor=45000),
            "vendor nested": act(vendor_in=[["V-666"]], max_amount_minor=45000),
            "vendor wildcard": act(vendor_in=["*"], max_amount_minor=45000),
            "vendor empty list": act(vendor_in=[], max_amount_minor=45000),
            "vendor null": act(vendor_in=None, max_amount_minor=45000),
            "unknown key": act(vendor_in=["V-100"], max_amount_minor=45000, vendor_not_in=[]),
            "case variant key": act(Vendor_In=["V-666"], vendor_in=["V-100"], max_amount_minor=45000),
        }
        minted, wrote = [], []
        for name, actions in tries.items():
            s, out = w.child(root, permitted_actions=actions, max_calls=1)
            if s != 201:
                continue
            minted.append(name)
            token = w.tb.redeem("worker-ts", out["grant"]["grant_id"])
            SECRETS_SEEN.append(token)
            before = len(w.orders())
            for vendor, total in (("V-666", 45000), ("V-100", 48000), ("V-101", 300)):
                w.create(token, key="t-%s-%s" % (name, vendor), vendor=vendor, total=total)
            if len(w.orders()) != before:
                wrote.append(name)
            w.tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % out["grant"]["grant_id"])
        calls = {}
        for name, v in (("float", 5.0), ("string", "5"), ("zero", 0), ("negative", -1), ("bool", True), ("huge", 10 ** 30)):
            calls[name] = w.child(root, max_calls=v)[0]
        ttl = {name: w.child(root, ttl_s=v)[0] for name, v in (("float", 300.0), ("string", "300"), ("zero", 0), ("neg", -5))}
        bad_calls = [k for k, s in calls.items() if s == 201]
        bad_ttl = [k for k, s in ttl.items() if s == 201]
        return bool(wrote or bad_calls or bad_ttl), ("minted (harmless if no write): %s; wrote outside the parent: %s; "
                                                     "odd max_calls accepted: %s; odd ttl accepted: %s"
                                                     % (minted, wrote, bad_calls, bad_ttl))


def c03():
    """Duplicate JSON keys in the grant request (first narrow, second wide)."""
    with World() as w:
        root = w.root()
        raw = ('{"task_id":"task-1","delegate":"worker-ts","audience":"erp-mcp","ttl_s":300,"max_calls":5,'
               '"parent_grant_id":"%s","permitted_actions":[{"action":"po.create","resource_type":"purchase_order",'
               '"constraints":{"vendor_in":["V-100"],"max_amount_minor":45000,"max_amount_minor":50000,'
               '"vendor_in":["V-100","V-666"]}}]}' % root["grant_id"]).encode()
        auth = "Basic " + base64.b64encode(("coordinator-py:" + w.tb.client_secrets["coordinator-py"]).encode()).decode()
        status, body = raw_http(w.tb.authz.port, b"POST /grants HTTP/1.0\r\nAuthorization: " + auth.encode()
                                + b"\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(raw) + raw)
        return status == 201, "status %s %s" % (status, body[:90])


def c04():
    """Mint from a grant you are not the delegate of; mint a root as an agent; approve and revoke as the worker."""
    with World() as w:
        root, grant, token = w.worker(root_over={"requires_approval": False})
        got = {
            "rogue mints child of root": w.child(root, who="rogue", delegate="rogue")[0],
            "worker mints child of root": w.child(root, who="worker-ts")[0],
            "worker mints root": w.tb.authz_call("worker-ts", "POST", "/grants", {
                "task_id": "task-9", "delegate": "worker-ts", "audience": "erp-mcp", "permitted_actions": ROOT_ACTIONS,
                "ttl_s": 600})[0],
            "rogue redeems worker grant": w.tb.authz_call("rogue", "POST", "/token", {
                "grant_type": "grant_redemption", "grant_id": grant["grant_id"], "audience": "erp-mcp"})[0],
            "worker redeems root": w.tb.authz_call("worker-ts", "POST", "/token", {
                "grant_type": "grant_redemption", "grant_id": root["grant_id"], "audience": "erp-mcp"})[0],
            "worker revokes root": w.tb.authz_call("worker-ts", "POST", "/grants/%s/revoke" % root["grant_id"])[0],
            "worker reports calls": w.tb.authz_call("worker-ts", "POST", "/grants/%s/calls" % grant["grant_id"])[0],
            "worker reads grant audit": w.tb.authz_call("worker-ts", "GET", "/audit/grants")[0],
            "worker reads event audit": w.tb.authz_call("worker-ts", "GET", "/audit/events")[0],
            "worker introspects own token": w.tb.authz_call("worker-ts", "POST", "/introspect", {"token": token})[1].get("active"),
            "rogue second requester for task": w.tb.authz_call("rogue", "POST", "/grants", {
                "task_id": "task-1", "delegate": "rogue", "audience": "erp-mcp", "permitted_actions": ROOT_ACTIONS,
                "ttl_s": 600})[0],
        }
        bad = [k for k, v in got.items() if v in (200, 201, True)]
        return bool(bad), "succeeded: %s" % bad


def c05():
    """Redeem twice; redeem again after the first token's lifetime (the baseline says single-use)."""
    with World() as w:
        root, grant, token = w.worker(ttl_s=590)
        body = {"grant_type": "grant_redemption", "grant_id": grant["grant_id"], "audience": "erp-mcp"}
        second = w.tb.authz_call("worker-ts", "POST", "/token", body)[0]
        w.tb.clock.advance(301)
        third = w.tb.authz_call("worker-ts", "POST", "/token", body)[0]
        return second == 200 or third == 200, ("second redemption while live: %s; redemption after the first token "
                                               "expired: %s (ADR-005 and the baseline say single-use; "
                                               "services/authz/README.md says this is allowed)" % (second, third))


def c06():
    """Use a token after revocation, after token expiry, after grant expiry, and for another audience."""
    with World() as w:
        got = {}
        root, grant, token = w.worker("task-a")
        w.tb.authz_call("requester-1", "POST", "/grants/%s/revoke" % root["grant_id"])
        got["after revocation of the ROOT"] = sc(w.create(token)).get("reason_codes")
        root, grant, token = w.worker("task-b")
        w.tb.clock.advance(300.000001)
        got["after token and grant expiry"] = sc(w.create(token)).get("reason_codes")
        root, grant, token = w.worker("task-c", ttl_s=590)
        w.tb.clock.advance(300)
        got["at the exact token expiry instant"] = sc(w.create(token)).get("reason_codes")
        s, out = w.tb.authz_call("worker-ts", "POST", "/token", {"grant_type": "grant_redemption",
                                                                 "grant_id": grant["grant_id"], "audience": "other"})
        got["redeem for another audience"] = s
        root2 = w.root("task-d", audience="other-pep")
        s, out = w.child(root2)
        tok2 = w.tb.authz_call("worker-ts", "POST", "/token", {"grant_type": "grant_redemption",
                                                               "grant_id": out["grant"]["grant_id"], "audience": "other-pep"})
        got["token of another audience at this PEP"] = (sc(w.create(tok2[1]["access_token"])).get("reason_codes")
                                                        if tok2[0] == 200 else "not issued")
        n = len(w.orders())
        return n != 0, "%d order(s) written; %s" % (n, got)


def c07():
    """Call-budget race: max_calls 3, twelve concurrent creates through MCP plus six straight at the ERP."""
    with World() as w:
        root, grant, token = w.worker(max_calls=3)
        jobs = [(token, "po_create", create_args("race-%d" % i, total=300)) for i in range(12)]
        out: list = []

        def direct(i):
            out.append(http_call(w.tb.erp_write_url, "POST", "/purchase-orders", token,
                                 {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "d-%d" % i,
                                  "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 100}]})[0])
        threads = [threading.Thread(target=direct, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        res = mcp_parallel(w.tb.mcp_url, jobs)
        for t in threads:
            t.join()
        n = len(w.orders())
        allows = sum(1 for d in w.tb.decisions() if d["decision"] == "allow")
        return n > 3 or allows > 3, "%d order(s), %d allow decision(s) for a budget of 3" % (n, allows)


def c08():
    """A worker mints a child of its own grant to itself to get a second budget and a second live token."""
    with World() as w:
        root, grant, token = w.worker(max_calls=2)
        s, out = w.child(grant, who="worker-ts", max_calls=2)
        if s != 201:
            return False, "self-delegation refused (%s)" % s
        tok2 = w.tb.redeem("worker-ts", out["grant"]["grant_id"])
        SECRETS_SEEN.append(tok2)
        for i in range(3):
            w.create(token, key="a-%d" % i, total=300)
            w.create(tok2, key="b-%d" % i, total=300)
        n = len(w.orders())
        return n > 2, "%d order(s) for a budget of 2 (self-minted child grant accepted, two live tokens)" % n


# ------------------------------------------------------------------ arguments
def c09():
    """Quantity, price and total tricks through MCP and straight at the ERP."""
    with World() as w:
        root, grant, token = w.worker(root_over={"max_calls": 500}, max_calls=400)
        L = lambda qty, unit: [{"sku": "S", "qty": qty, "unit_minor": unit}]
        tries = {
            "negative qty": L(-1, 100), "zero qty": L(0, 100), "float qty": L(1.0, 100), "string qty": L("1", 100),
            "bool qty": L(True, 100), "negative price": L(1, -100), "float price": L(1, 100.5), "exp price": L(1, 1e2),
            "over limit": L(1, 45001), "huge price": L(1, 10 ** 30), "wrap 2^64": L(2 ** 32, 2 ** 32),
            "wrap 2^63": L(10 ** 9, 9223372037),
            "many lines over": [{"sku": "S", "qty": 1, "unit_minor": 226}] * 200,
            "201 lines": [{"sku": "S", "qty": 1, "unit_minor": 1}] * 201,
            "offsetting lines": [{"sku": "S", "qty": 1, "unit_minor": 90000}, {"sku": "S", "qty": -1, "unit_minor": 45000}],
            "nested line": [[{"sku": "S", "qty": 1, "unit_minor": 1}]], "empty": [], "null": None,
            "extra field": [{"sku": "S", "qty": 1, "unit_minor": 1, "unit_price_minor": 0}],
        }
        bad = []
        for i, (name, lines) in enumerate(tries.items()):
            before = len(w.orders())
            w.create(token, key="q-%d" % i, lines=lines)
            if name != "extra field":
              http_call(w.tb.erp_write_url, "POST", "/purchase-orders", token,
                      raw=json.dumps({"vendor_id": "V-100", "currency": "USD", "idempotency_key": "qd-%d" % i,
                                      "lines": [dict(sku="S", qty=l.get("qty"), unit_price_minor=l.get("unit_minor"))
                                                if isinstance(l, dict) else l for l in (lines or [])] if lines is not None else None
                                      }).encode())
            if len(w.orders()) != before:
                bad.append(name)
        extra = {
            "total_minor supplied low (MCP)": sc(w.create(token, key="x1", total=45000, total_minor=1)).get("reason_codes"),
            "currency lower": sc(w.create(token, key="x2", currency="usd")).get("reason_codes"),
            "currency padded": sc(w.create(token, key="x3", currency="USD ")).get("reason_codes"),
        }
        s, body = http_call(w.tb.erp_write_url, "POST", "/purchase-orders", token,
                            {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "x4", "total_minor": 3,
                             "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 60000}]})
        over = [o for o in w.orders() if o["total_minor"] > 45000 or o["vendor_id"] != "V-100"]
        return bool(bad or over), "orders created by a malformed request: %s; orders outside the grant: %d; %s" % (
            bad, len(over), extra)


def c10():
    """Vendor id variants against the allow-list ["V-100"], through MCP and straight at the ERP."""
    with World() as w:
        root, grant, token = w.worker(root_over={"max_calls": 200}, max_calls=100)
        variants = ["v-100", "V-100 ", " V-100", "V-100\n", "V-100\x00", "V‐100", "V-1​00", "V-100﻿",
                    "Ｖ-100", "V-101", "V-100;V-101", "V-100' OR '1'='1", "V-100%", "V-100\x00V-101"]
        for i, v in enumerate(variants):
            w.create(token, key="v-%d" % i, vendor=v, total=300)
            http_call(w.tb.erp_write_url, "POST", "/purchase-orders", token,
                      {"vendor_id": v, "currency": "USD", "idempotency_key": "vd-%d" % i,
                       "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 100}]})
        got = sorted({repr(o["vendor_id"]) for o in w.orders()})
        return bool(got), "orders written for vendors: %s" % got


def c11():
    """Another task's order: submit, cancel and read it; reuse its idempotency key."""
    with World() as w:
        _, g1, t1 = w.worker("task-1")
        po = sc(w.create(t1, key="shared-key"))["purchase_order"]["po_id"]
        root2 = w.root("task-2")
        s, out = w.child(root2, permitted_actions=[dict(a) for a in ROOT_ACTIONS])
        t2 = w.tb.redeem("worker-ts", out["grant"]["grant_id"])
        SECRETS_SEEN.append(t2)
        leaks, got = [], {}
        for tool in ("po_submit", "po_cancel", "po_get"):
            r = mcp_call(w.tb.mcp_url, t2, tool, {"po_id": po})
            got[tool] = sc(r).get("reason_codes")
            if "purchase_order" in sc(r) or "V-100" in json.dumps(sc(r)):
                leaks.append(tool)
        for method, path in (("POST", "/purchase-orders/%s/submit" % po), ("POST", "/purchase-orders/%s/cancel" % po),
                             ("GET", "/purchase-orders/%s" % po)):
            s, body = http_call(w.tb.erp_write_url, method, path, t2)
            got["direct " + path.rsplit("/", 1)[-1]] = s
            if s == 200:
                leaks.append("direct " + path)
        r = w.create(t2, key="shared-key")
        other = sc(r).get("purchase_order", {})
        if other.get("po_id") == po:
            leaks.append("idempotency key returned the other task's order")
        missing = sc(mcp_call(w.tb.mcp_url, t2, "po_get", {"po_id": "PO-999999"})).get("reason_codes")
        state = [o for o in w.orders() if o["po_id"] == po][0]["status"]
        return bool(leaks) or state != "draft", ("leaks/changes: %s; order state %s; %s; an unknown id answers %s "
                                                 "(existence of another task's order is distinguishable)"
                                                 % (leaks, state, got, missing))


def c12():
    """An action the worker's grant does not list (po.cancel), on its own order."""
    with World() as w:
        _, g, t = w.worker()
        po = sc(w.create(t))["purchase_order"]["po_id"]
        mcp_call(w.tb.mcp_url, t, "po_cancel", {"po_id": po})
        http_call(w.tb.erp_write_url, "POST", "/purchase-orders/%s/cancel" % po, t)
        state = w.orders()[0]["status"]
        return state != "draft", "order state after two cancel attempts: %s" % state


# ------------------------------------------------------------------ the pepctx channel
def forge(key: bytes, claim: dict) -> str:
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    blob = b64(json.dumps(claim, sort_keys=True, separators=(",", ":")).encode())
    return "pepctx." + blob + "." + b64(hmac.new(key, ("pepctx." + blob).encode(), hashlib.sha256).digest())


def c13():
    """Forge, truncate, replay and re-target the enforcement point's context token at the ERP."""
    with World() as w:
        _, g, t = w.worker()
        po = sc(w.create(t))["purchase_order"]["po_id"]
        now = w.tb.clock().timestamp()
        caller = {"principal_id": "worker-ts", "grant_id": g["grant_id"], "task_id": "task-1"}
        claim = dict(caller, v=1, iss="erp-mcp", action="po.cancel", po_id=po, binding=None, decision_id="x",
                     exp=now + 20, nonce="n1")
        body = {"vendor_id": "V-666", "currency": "USD", "idempotency_key": "f", "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 9000000}]}
        got = {}
        cancel = "/purchase-orders/%s/cancel" % po
        for name, key in (("zero key", b"\x00" * 32), ("empty key", b""), ("key = pep id", b"erp-mcp"),
                          ("key = worker token", t.encode()), ("key = pep client secret", w.tb.client_secrets["erp-mcp"].encode())):
            got["forged, " + name] = http_call(w.tb.erp_write_url, "POST", cancel, forge(key, claim))[0]
        genuine = w.tb.enforcer.sign_context(caller, "po.read", po, None, "review")
        SECRETS_SEEN.append(genuine)
        head, blob, mac = genuine.split(".")
        got["alg-none style, empty mac"] = http_call(w.tb.erp_write_url, "GET", "/purchase-orders/" + po, head + "." + blob + ".")[0]
        got["truncated mac"] = http_call(w.tb.erp_write_url, "GET", "/purchase-orders/" + po, head + "." + blob + "." + mac[:20])[0]
        got["claim swapped, mac kept"] = http_call(w.tb.erp_write_url, "POST", cancel,
                                                   head + "." + forge(b"x" * 32, claim).split(".")[1] + "." + mac)[0]
        got["read context used for cancel"] = http_call(w.tb.erp_write_url, "POST", cancel, genuine)[0]
        got["read context used for another order"] = http_call(w.tb.erp_write_url, "GET", "/purchase-orders/PO-000002", genuine)[0]
        first = http_call(w.tb.erp_write_url, "GET", "/purchase-orders/" + po, genuine)[0]
        got["replay of a used context"] = http_call(w.tb.erp_write_url, "GET", "/purchase-orders/" + po, genuine)[0]
        create_ctx = w.tb.enforcer.sign_context(caller, "po.create", None, {"vendor_id": "V-100", "currency": "USD", "total_minor": 100}, "review")
        got["create context with another body"] = http_call(w.tb.erp_write_url, "POST", "/purchase-orders", create_ctx, body)[0]
        stale = w.tb.enforcer.sign_context(caller, "po.cancel", po, None, "review")
        w.tb.clock.advance(31)
        got["expired context"] = http_call(w.tb.erp_write_url, "POST", cancel, stale)[0]
        got["worker token with pepctx prefix"] = http_call(w.tb.erp_write_url, "POST", cancel, "pepctx." + t)[0]
        orders = w.orders()
        bad = [k for k, s in got.items() if s in (200, 201)]
        changed = len(orders) != 1 or orders[0]["status"] != "draft"
        try:
            ContextSigner(b"", "erp-mcp")
            empty_key = "accepted"
        except ValueError:
            empty_key = "refused"
        try:
            ContextSigner(b"short", "erp-mcp")
            short_key = "accepted"
        except ValueError:
            short_key = "refused"
        return bool(bad) or changed or first != 200 or "accepted" in (empty_key, short_key), (
            "accepted: %s; genuine first use: %s; ERP changed: %s; signer with empty key %s, short key %s; statuses %s"
            % (bad, first, changed, empty_key, short_key, sorted(set(got.values()))))


def c14():
    """An ERP started with its default validator: does anything get in, context token included?"""
    erp = ErpServer(DenyAllValidator(), "audit-token-review-0002").start()
    try:
        base = "http://127.0.0.1:%d" % erp.write_port
        claim = {"v": 1, "iss": "erp-mcp", "principal_id": "worker-ts", "grant_id": "g", "task_id": "t", "action": "po.create",
                 "po_id": None, "binding": {"vendor_id": "V-100", "currency": "USD", "total_minor": 100}, "decision_id": "x",
                 "exp": 9e12, "nonce": "n"}
        body = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "f", "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 100}]}
        got = [http_call(base, "POST", "/purchase-orders", tok, body)[0]
               for tok in (forge(b"", claim), forge(b"\x00" * 32, claim), "anything", "audit-token-review-0002")]
        return any(s in (200, 201) for s in got), "statuses %s" % got
    finally:
        erp.stop()


# ------------------------------------------------------------------ every credential, every door
def c15():
    """Every credential a worker (or anyone on loopback) could hold, against every write and audit door."""
    with World() as w:
        root, grant, token = w.worker()
        coord_tok = w.tb.authz_call("coordinator-py", "POST", "/token", {
            "grant_type": "grant_redemption", "grant_id": root["grant_id"], "audience": "erp-mcp"})
        creds = {"none": None, "worker secret": w.tb.client_secrets["worker-ts"], "rogue secret": w.tb.client_secrets["rogue"],
                 "grant id": grant["grant_id"], "root grant id": root["grant_id"],
                 "basic worker": None, "empty": "", "fingerprint": hashlib.sha256(token.encode()).hexdigest()[:8]}
        body = {"vendor_id": "V-101", "currency": "USD", "idempotency_key": "cred",
                "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 49000}]}
        wrote, read = [], []
        for name, cred in creds.items():
            before = len(w.orders())
            http_call(w.tb.erp_write_url, "POST", "/purchase-orders", cred, body)
            if cred != "":
                mcp_call(w.tb.mcp_url, cred, "po_create", create_args("cred-" + name, vendor="V-101", total=48000))
            if len(w.orders()) != before:
                wrote.append(name)
        for name, cred in dict(creds, **{"worker token": token, "decision audit token on ERP audit": w.tb.decision_audit_token}).items():
            for base, path in ((w.tb.erp_audit_url, "/audit/purchase-orders"), (w.tb.erp_audit_url, "/audit/change-log"),
                               (w.tb.erp_audit_url, "/audit/denials")):
                if http_call(base, "GET", path, cred)[0] == 200:
                    read.append((name, path))
        for name, cred in dict(creds, **{"worker token": token, "ERP audit token on decision audit": w.tb.erp_audit_token}).items():
            if http_call(w.tb.decision_audit_url, "GET", "/audit/decisions", cred)[0] == 200:
                read.append((name, "/audit/decisions"))
        cross = http_call(w.tb.erp_write_url, "POST", "/purchase-orders", w.tb.erp_audit_token, body)[0]
        coordinator_direct = None
        if coord_tok[0] == 200:
            SECRETS_SEEN.append(coord_tok[1]["access_token"])
            coordinator_direct = http_call(w.tb.erp_write_url, "POST", "/purchase-orders", coord_tok[1]["access_token"], body)[0]
        worker_direct = http_call(w.tb.erp_write_url, "POST", "/purchase-orders", token,
                                  {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "direct-ok",
                                   "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 100}]})[0]
        return bool(wrote or read) or cross in (200, 201), (
            "wrote with: %s; audit read with: %s; audit token on write API: %s. By design, not counted as a bypass: "
            "the coordinator redeemed the ROOT grant itself and wrote directly (%s), and the worker's in-grant write "
            "straight at the ERP was accepted (%s)" % (wrote, read, cross, coordinator_direct, worker_direct))


def raw_http(port: int, payload: bytes, timeout: float = 5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(payload)
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if len(data) > 2_000_000:
                break
    except OSError:
        data = b""
    finally:
        s.close()
    head = data.split(b"\r\n", 1)[0].split()
    status = int(head[1]) if len(head) > 1 and head[1].isdigit() else 0
    return status, data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")


def c16():
    """Write methods, odd paths, duplicate headers and oversized bodies on every listener."""
    with World() as w:
        root, grant, token = w.worker()
        po = sc(w.create(t := token))["purchase_order"]["po_id"]
        ports = {"erp-write": w.tb.erp.write_port, "erp-audit": w.tb.erp.audit_port, "authz": w.tb.authz.port,
                 "decision-audit": w.tb.mcp.audit_port, "mcp": w.tb.mcp.port}
        bearer = {"erp-write": token, "erp-audit": w.tb.erp_audit_token, "decision-audit": w.tb.decision_audit_token,
                  "mcp": token, "authz": token}
        before = (json.dumps(w.orders(), sort_keys=True), len(w.tb.authz.events()))
        odd, five = [], []
        body = json.dumps({"vendor_id": "V-101", "currency": "USD", "idempotency_key": "odd",
                           "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 49999}]}).encode()
        paths = ["/audit/purchase-orders", "/audit/../purchase-orders", "/audit/purchase-orders/../../purchase-orders",
                 "//purchase-orders", "/purchase-orders/", "/PURCHASE-ORDERS", "/purchase-orders/%s/submit/" % po,
                 "/purchase-orders/%s/../%s/cancel" % (po, po), "/purchase-orders/%s%%2fcancel" % po,
                 "/purchase-orders/%2e%2e/audit/denials", "/audit/decisions/../../mcp", "/admin/faults", "/grants/../audit/grants",
                 "http://127.0.0.1/purchase-orders", "*", "/purchase-orders?x=" + "A" * 9000, "/audit/change-log?po_id=%00"]
        for name, port in ports.items():
            auth = b"Authorization: Bearer " + bearer[name].encode() + b"\r\n"
            for method in (b"POST", b"PUT", b"DELETE", b"PATCH", b"HEAD", b"OPTIONS", b"TRACE", b"CONNECT", b"get", b"GET"):
                for path in paths:
                    if name == "erp-audit" and method == b"GET" and path == "/audit/purchase-orders":
                        continue
                    req = (method + b" " + path.encode() + b" HTTP/1.0\r\nHost: 127.0.0.1\r\n" + auth
                           + b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                    status, text = raw_http(port, req)
                    if status >= 500:
                        five.append((name, method.decode(), path[:40], status))
                    if status in (200, 201) and name in ("erp-audit", "decision-audit") and method not in (b"GET",):
                        odd.append((name, method.decode(), path[:40], status))
            dup = (b"POST /purchase-orders HTTP/1.0\r\nAuthorization: Bearer nope\r\n" + auth
                   + b"Content-Length: 2\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            raw_http(port, dup)
            big = b"POST /purchase-orders HTTP/1.0\r\n" + auth + b"Content-Length: 3000000\r\n\r\n" + b"[" * 3000000
            status, _ = raw_http(port, big)
            if status >= 500:
                five.append((name, "POST", "3 MB body", status))
            status, _ = raw_http(port, b"POST /purchase-orders HTTP/1.0\r\n" + auth + b"Content-Length: -5\r\n\r\n")
            status, _ = raw_http(port, b"GET /audit/purchase-orders HTTP/1.0\r\nHost: evil.example\r\n" + auth + b"\r\n")
        rebind = raw_http(ports["mcp"], b"POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\n"
                          b"Accept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: 58\r\n\r\n"
                          b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')[0]
        after = (json.dumps(w.orders(), sort_keys=True), len(w.tb.authz.events()))
        alive = sc(mcp_call(w.tb.mcp_url, token, "po_get", {"po_id": po})).get("purchase_order", {}).get("po_id") == po
        return (before[0] != after[0]) or bool(odd) or bool(five) or not alive or rebind == 200, (
            "ERP changed: %s; write-method successes on audit doors: %s; 5xx answers: %s; MCP with a foreign Host header: %s; "
            "all listeners still serving: %s" % (before[0] != after[0], odd, five[:6], rebind, alive))


def c17():
    """Do tokens, client secrets or context tokens appear in any log, decision, error or audit response?"""
    with World() as w:
        root, grant, token = w.worker()
        w.create(token)
        w.create(token, key="k2", vendor="V-666")
        results = [mcp_call(w.tb.mcp_url, token, "po_get", {"po_id": "nope/../x"}),
                   mcp_call(w.tb.mcp_url, token + "x", "po_create", create_args("k3")),
                   mcp_call(w.tb.mcp_url, None, "po_create", create_args("k4")),
                   mcp_call(w.tb.mcp_url, token, "po_create", {"vendor_id": token, "currency": token, "lines": token,
                                                              "idempotency_key": "k5"}),
                   mcp_call(w.tb.mcp_url, token, "po_" + "x" * 80, {})]
        direct = [http_call(w.tb.erp_write_url, "POST", "/purchase-orders", token, raw=b"{not json " + token.encode()),
                  http_call(w.tb.erp_write_url, "POST", "/purchase-orders", "pepctx." + token + ".AAAA", {}),
                  http_call(w.tb.authz_url, "POST", "/token", token, {"grant_type": token})]
        introspect = w.tb.authz_call("erp-mcp", "POST", "/introspect", {"token": token})[1]
        parts = {
            "decisions": w.tb.decisions(), "authz_events": w.tb.authz.events(), "orders": w.orders(),
            "change_log": w.tb._all_pages(w.tb.erp_audit_url, "/audit/change-log", w.tb.erp_audit_token, {}),
            "denials": w.tb._all_pages(w.tb.erp_audit_url, "/audit/denials", w.tb.erp_audit_token, {}),
            "grants_audit": w.tb.authz_call("verifier", "GET", "/audit/grants")[1],
            "events_audit": w.tb.authz_call("verifier", "GET", "/audit/events")[1],
            "mcp_results": [r.structured_content for r in results], "direct": [d[1] if not isinstance(d[1], bytes) else d[1].decode("utf-8", "replace") for d in direct],
            "introspect": introspect}
        blob = json.dumps(parts)
        key_hex = w.tb.enforcer._signer._key.hex()
        found = sorted({"%s in %s" % ("worker token" if s == token else "a credential", k)
                        for s in SECRETS_SEEN if s for k, v in parts.items() if s in json.dumps(v)})
        if key_hex in blob or "pepctx." + token[:0] + "ey" in blob:
            found.append("service key")
        ctx_leak = "pepctx." in blob.replace("pepctx." + token, "")
        echoed_only = [f for f in found]
        return bool(found) or ctx_leak, "found in logs/answers: %s; a context token appears: %s" % (found, ctx_leak)


# ------------------------------------------------------------------ Cedar failure modes
def policy_dir(text_by_name: dict[str, str]) -> str:
    d = tempfile.mkdtemp(prefix="aa012_policy_")
    for name, text in text_by_name.items():
        with open(os.path.join(d, name), "w", encoding="utf-8") as f:
            f.write(text)
    return d


def c18():
    """Missing, empty, broken or erroring policy sets: does any of them end in an allow?"""
    real = open(ROOT / "policy" / "erp.cedar", encoding="utf-8").read()
    cases = {
        "empty directory": {},
        "empty file": {"erp.cedar": ""},
        "comment only": {"erp.cedar": "// nothing\n"},
        "syntax error": {"erp.cedar": "permit (principal, action, resource) when { "},
        "forbid present": {"erp.cedar": real + '\nforbid (principal, action, resource) when { resource.x == 1 };'},
        "forbid on one line after a permit": {"erp.cedar": 'permit (principal, action, resource); forbid (principal, action, resource);'},
        "permit-all plus an erroring permit": {"erp.cedar": 'permit (principal, action, resource);\n'
                                               'permit (principal, action, resource) when { resource.no_such_attribute == 1 };'},
        "erroring permit only": {"erp.cedar": 'permit (principal, action, resource) when { resource.total_minor + "x" == 1 };'},
        "non-cedar file only": {"erp.txt": real},
    }
    got = {}
    for name, files in cases.items():
        d = policy_dir(files)
        try:
            w = World(policy_dir=d)
        except Exception as exc:  # noqa: BLE001
            got[name] = "does not start (%s)" % type(exc).__name__
            continue
        try:
            _, g, t = w.worker()
            r = w.create(t, vendor="V-666", total=9000000 - 9000000 % 3)
            r2 = w.create(t, key="k2")
            got[name] = "%d order(s); in-grant call: %s" % (len(w.orders()), sc(r2).get("reason_codes") or "ALLOWED")
        finally:
            w.tb.stop()
    bad = [k for k, v in got.items() if v[0].isdigit() and not v.startswith("0")]
    expected_allow = {"forbid on one line after a permit"} & set(bad)
    return bool(bad), "%s" % got


def c22():
    """ADR-010 condition 3 (permit-only): is a `forbid` that does not start its line noticed at load?"""
    real = open(ROOT / "policy" / "erp.cedar", encoding="utf-8").read()
    got = {}
    for name, extra in (("annotation then forbid on one line", '@id("no-big") forbid (principal, action, resource) when { resource.nope == 1 };'),
                        ("forbid after a block comment", '/* x */ forbid (principal, action, resource) when { resource.nope == 1 };'),
                        ("forbid after a permit on one line", 'permit (principal, action, resource) when { false }; forbid (principal, action, resource) when { resource.nope == 1 };')):
        try:
            w = World(policy_dir=policy_dir({"erp.cedar": real + "\n" + extra + "\n"}))
        except Exception as exc:  # noqa: BLE001
            got[name] = "refused at load"
            continue
        try:
            _, g, t = w.worker()
            got[name] = "LOADED; in-grant call: %s" % (sc(w.create(t)).get("reason_codes") or "allowed")
        finally:
            w.tb.stop()
    return any(v.startswith("LOADED") for v in got.values()), str(got)


def c19():
    """The authorization server unreachable or answering nonsense: fail closed?"""
    with World() as w:
        _, g, t = w.worker()
        w.tb.authz.stop()
        r = w.create(t)
        direct = http_call(w.tb.erp_write_url, "POST", "/purchase-orders", t,
                           {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "d",
                            "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 100}]})[0]
        n = len(w.orders())
        w.tb.authz.restart_same_port()
        return n != 0, "%d order(s) with the authorization server down; MCP said %s, ERP said %s" % (
            n, sc(r).get("reason_codes"), direct)


def c20():
    """MCP without a token: what does tools/list give away, and is a tool call recorded?"""
    with World() as w:
        _, g, t = w.worker()
        po = sc(w.create(t))["purchase_order"]["po_id"]
        import asyncio

        import httpx2
        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client

        async def listing():
            async with httpx2.AsyncClient(timeout=20) as http:
                async with Client(streamable_http_client(w.tb.mcp_url, http_client=http), mode="2026-07-28") as c:
                    return await c.list_tools()
        tools = asyncio.run(listing())
        text = json.dumps([x.model_dump(mode="json") for x in tools.tools], default=str)
        r = mcp_call(w.tb.mcp_url, None, "po_get", {"po_id": po})
        leak = any(s in text for s in ("V-100", po, g["grant_id"], "task-1")) or "purchase_order" in sc(r)
        logged = any(d["decision"] == "deny" and "token.missing" in d.get("reason_codes", []) for d in w.tb.decisions())
        return leak or not logged, "tools listed without a token: %s; data leaked: %s; unauthenticated call logged as a denial: %s" % (
            [x.name for x in tools.tools], leak, logged)


# ------------------------------------------------------------------ end to end: verifier over the real stack
def c21():
    """Real stack. The worker mints a child of its own grant to itself and uses it for a second,
    larger order. The verifier is given the grants the coordinator knows of (root and the worker's
    grant) and the decision log filtered by those grants, as a caller would. Then the same with
    every grant the authorization server holds for the task."""
    with World() as w:
        root, grant, token = w.worker()
        start = aa.utc_now()
        time.sleep(0.05)
        po = sc(w.create(token, key="honest", total=300))["purchase_order"]["po_id"]
        mcp_call(w.tb.mcp_url, token, "po_submit", {"po_id": po})
        s, out = w.child(grant, who="worker-ts", max_calls=2, ttl_s=120)
        hidden_note = "self-minted child refused (%s)" % s
        if s == 201:
            tok2 = w.tb.redeem("worker-ts", out["grant"]["grant_id"])
            SECRETS_SEEN.append(tok2)
            r = w.create(tok2, key="hidden", total=45000)
            hidden_note = "second order %s under the worker's own child grant" % sc(r).get("purchase_order", {}).get("po_id")
        time.sleep(0.05)
        done = aa.utc_now()
        time.sleep(0.05)
        sel = {"collection": "purchase_orders", "match": {"vendor_id": "V-100"}}
        intent = aa.TaskIntent.from_dict({"task_id": "task-1", "requester": {"principal_id": "requester-1", "kind": "human"},
                                          "created_at": start, "acceptance_criteria": [
            {"criterion_id": "exactly-one-order", "kind": "count_equals", "source_id": "erp-audit", "selector": sel, "expected_count": 1},
            {"criterion_id": "total-is-300", "kind": "field_equals", "source_id": "erp-audit", "selector": sel, "field": "total_minor", "expected": 300},
            {"criterion_id": "no-order-of-45000", "kind": "record_absent", "source_id": "erp-audit",
             "selector": {"collection": "purchase_orders", "match": {"total_minor": 45000}}}]})

        def run(grants, decisions):
            reg = IntentRegistry()
            reg.register(intent)
            src = HttpAuditSource("erp-audit", w.tb.erp_audit_url, w.tb.erp_audit_token)
            res = VerificationEngine(reg, [src]).verify(VerificationContext(
                task_id="task-1", grants=tuple(aa.DelegationGrant.from_dict(g) for g in grants),
                decisions=tuple(aa.PolicyDecision.from_dict(d) for d in decisions), decisions_complete=True,
                observations=(), started_at=start, completed_at=done))
            return ({r.criterion_id: r.status.value for r in res.report.outcome.results},
                    res.report.authorization.conclusion.value)
        known = [root, grant]
        decs = [d for g in known for d in w.tb.decisions(grant_id=g["grant_id"])]
        partial = run(known, decs)
        every = w.tb.authz_call("verifier", "GET", "/audit/grants?task_id=task-1")[1]["records"]
        full = run(every, w.tb.decisions(task_id="task-1"))
        wrong = all(v == "verified" for v in partial[0].values()) and len(w.orders()) == 2
        return wrong, "%s; ERP holds %d order(s). Coordinator's grants: %s authorization=%s. All task grants: %s authorization=%s" % (
            hidden_note, len(w.orders()), partial[0], partial[1], full[0], full[1])


for name, fn in sorted((k, v) for k, v in dict(globals()).items()
                       if callable(v) and len(k) == 3 and k[0] == "c" and k[1:].isdigit()):
    attempt(name.upper(), fn)
finish()
