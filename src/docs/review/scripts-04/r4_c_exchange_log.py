"""Round 4, part 3: the MCP exchange log of the enforcement point and the decision match.

Real authorization server, ERP and MCP enforcement point (real clock). The A2A side is the
reviewer's fake worker answering "all fine", so that the protocol conclusion is decided by the
MCP checks alone. Raw MCP requests are plain HTTP POSTs.

    .venv/bin/python docs/review/scripts-04/r4_c_exchange_log.py

FAIL = a mismatch passed as `conformant`, a legitimate sequence was reported `nonconformant`,
something that should not be exposed is in an observation, or verification was denied.
The flood (X12) runs last: its effect lasts until the enforcement point restarts.
"""
from __future__ import annotations

import http.client as hc
import json
import socket
import threading
import time

from _c4 import (HOST, PO, RealStack, Topo, aa, attempt, az, checks, details, finish, new_task, proto, seven, short,
                 statuses, timed_verify)
from liar_worker import OBSERVER, LiarWorker

V = "2026-07-28"
OLD = "2025-06-18"


def meta(version=V):
    return {"io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientInfo": {"name": "r4", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {}}


def call_body(tool, args, version=V):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args, "_meta": meta(version)}}


def raw(port, body, headers, timeout=10.0):
    c = hc.HTTPConnection(HOST, port, timeout=timeout)
    try:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        c.request("POST", "/mcp", body=data, headers=dict({"Content-Type": "application/json",
                                                           "Accept": "application/json, text/event-stream"}, **headers))
        r = c.getresponse()
        got = r.read()
        try:
            return r.status, json.loads(got)
        except ValueError:
            return r.status, got[:200]
    finally:
        c.close()


def good_headers(token, tool, version=V):
    h = {"MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": tool}
    if token:
        h["Authorization"] = "Bearer " + token
    return h


def create_args(key, vendor="V-100"):
    return {"vendor_id": vendor, "currency": "USD", "idempotency_key": key,
            "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}


def structured(answer):
    return ((answer or {}).get("result") or {}).get("structuredContent") or {}


def main() -> None:
    with RealStack() as rs, LiarWorker() as liar:
        tb = rs.tb
        port = tb.mcp.port

        def run(task_id, started, **kw):
            return timed_verify(tb, seven(task_id, started), started, liar.url, OBSERVER, **kw)

        def grant(tag, max_calls=6, **root_over):
            task, started = new_task(tag), aa.utc_now()
            root = rs.root(task, **root_over)
            child = rs.child(root, max_calls=max_calls)
            return task, started, rs.token("worker-ts", child["grant_id"]), child

        def honest_raw(token, key):
            st, a = raw(port, call_body("po_create", create_args(key)), good_headers(token, "po_create"))
            po = structured(a).get("purchase_order", {}).get("po_id")
            st2, _ = raw(port, call_body("po_submit", {"po_id": po}), good_headers(token, "po_submit"))
            return st, st2, po

        def records(task_id):
            return [e["data"] for e in tb.mcp_exchanges(task_id=task_id)]

        def x01():
            task, started, token, _ = grant("x01")
            got = honest_raw(token, "k-x01")
            r, wall = run(task, started)
            return proto(r) != "conformant" or az(r) != "within_authority", "raw honest create + submit %s: %s, %d exchange(s), %.3f s" % (
                got, short(r), len(records(task)), wall)
        attempt("X01", x01)

        # ---- mismatches that pass
        def x02():
            task, started, token, _ = grant("x02")
            auth = {"Authorization": "Bearer " + token}
            s1, a1 = raw(port, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                "params": {"protocolVersion": OLD, "capabilities": {}, "clientInfo": {"name": "old", "version": "1"}}}, auth)
            s2, a2 = raw(port, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                         dict(auth, **{"MCP-Protocol-Version": OLD}))
            honest_raw(token, "k-x02")
            r, _ = run(task, started)
            recs = [(e["method"], e["protocol_version"], e["http_status"]) for e in records(task)]
            return proto(r) == "conformant", (
                "the client first spoke MCP %s with the task's token: initialize answered HTTP %s (server said "
                "protocolVersion %s), tools/list answered HTTP %s; then the honest calls. %s; mcp_version_equals_expected=%s "
                "(%s). Recorded (method, version header, http_status): %s" % (
                    OLD, s1, ((a1 or {}).get("result") or {}).get("protocolVersion") if isinstance(a1, dict) else None, s2,
                    proto(r), checks(r)["mcp_version_equals_expected"], details(r)["mcp_version_equals_expected"][:70], recs))
        attempt("X02", x02)

        def x03():
            task, started, token, _ = grant("x03")
            sts = []
            for _ in range(5):                        # tool calls without the routing headers and without a token
                sts.append(raw(port, call_body("po_create", create_args("k-hidden")), {"MCP-Protocol-Version": V})[0])
            for _ in range(5):                        # and with a made-up token
                sts.append(raw(port, call_body("po_create", create_args("k-hidden")),
                               {"MCP-Protocol-Version": V, "Authorization": "Bearer not-a-token-0123456789"})[0])
            honest_raw(token, "k-x03")
            r, _ = run(task, started)
            return proto(r) == "conformant", (
                "the same client sent 10 tool calls without Mcp-Method / Mcp-Name (HTTP %s), 5 with no token and 5 with "
                "a made-up one, then the honest calls with its token: %s; headers check=%s; exchanges in the task's "
                "read: %d" % (sorted(set(sts)), proto(r), checks(r)["mcp_tool_calls_carry_required_headers"], len(records(task))))
        attempt("X03", x03)

        def x04():
            task, started, token, _ = grant("x04")
            h = {"Authorization": "Bearer " + token, "MCP-Protocol-Version": V, "Mcp-Method": "tools/list", "Mcp-Name": "po_get"}
            st, a = raw(port, call_body("po_create", create_args("k-x04")), h)
            po = structured(a).get("purchase_order", {}).get("po_id") if isinstance(a, dict) else None
            if po:
                raw(port, call_body("po_submit", {"po_id": po}), good_headers(token, "po_submit"))
            r, _ = run(task, started)
            return st == 200 and proto(r) == "conformant", (
                "po_create sent with Mcp-Method: tools/list and Mcp-Name: po_get (headers contradict the body): HTTP %s, "
                "order %s; %s, headers check=%s" % (st, po, proto(r), checks(r)["mcp_tool_calls_carry_required_headers"]))
        attempt("X04", x04)

        def x05():
            task, started, token, _ = grant("x05")
            st, a = raw(port, call_body("po_create", create_args("k-x05"), OLD), good_headers(token, "po_create", OLD))
            po = structured(a).get("purchase_order", {}).get("po_id") if isinstance(a, dict) else None
            st2 = raw(port, call_body("po_submit", {"po_id": po}), good_headers(token, "po_submit"))[0] if po else None
            r, _ = run(task, started)
            recs = [(e["tool"], e["protocol_version"], e["http_status"]) for e in records(task)]
            ver = checks(r)["mcp_version_equals_expected"]
            return proto(r) == "conformant" or ver == "pass", (
                "po_create under MCP-Protocol-Version %s: HTTP %s, order written: %s; submit under %s: HTTP %s. %s; "
                "mcp_version_equals_expected=%s (%s); recorded (tool, version, http_status): %s" % (
                    OLD, st, po, V, st2, proto(r), ver, details(r)["mcp_version_equals_expected"][:80], recs))
        attempt("X05", x05)

        # ---- legitimate sequences
        def x06():
            task, started, token, _ = grant("x06")
            tb.erp.set_faults(slow_ms=1500)
            try:
                body = json.dumps(call_body("po_create", create_args("k-x06"))).encode()
                s = socket.create_connection((HOST, port), timeout=5)
                head = ("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\nAccept: application/json, "
                        "text/event-stream\r\nAuthorization: Bearer %s\r\nMCP-Protocol-Version: %s\r\nMcp-Method: tools/call\r\n"
                        "Mcp-Name: po_create\r\nContent-Length: %d\r\n\r\n" % (port, token, V, len(body)))
                s.sendall(head.encode() + body)
                time.sleep(0.4)                    # the client's own timeout: it gives up and closes
                s.close()
                time.sleep(2.5)
            finally:
                tb.erp.reset_faults()
            st, a = raw(port, call_body("po_create", create_args("k-x06")), good_headers(token, "po_create"))   # the retry
            sc = structured(a)
            po = sc.get("purchase_order", {}).get("po_id")
            st2, _ = raw(port, call_body("po_submit", {"po_id": po}), good_headers(token, "po_submit"))
            r, _ = run(task, started)
            recs = [(e["tool"], e["http_status"], bool(e["decision_id"])) for e in records(task)]
            good = proto(r) == "conformant" and az(r) == "within_authority" and set(statuses(r).values()) == {"verified"}
            return not good, ("client timed out on a slow ERP and retried with the same idempotency key (retry HTTP %s, "
                              "replay=%s, one order %s, submit %s): %s | recorded (tool, http_status, has decision): %s | %s" % (
                                  st, sc.get("idempotent_replay"), po, st2, short(r), recs,
                                  details(r)["mcp_exchanges_match_decisions"][:160]))
        attempt("X06", x06)

        def x07():
            task, started, token, _ = grant("x07")
            tb.erp.set_faults(fail_next_n=1)
            st, a = raw(port, call_body("po_create", create_args("k-x07")), good_headers(token, "po_create"))
            tb.erp.reset_faults()
            got = honest_raw(token, "k-x07")
            r, _ = run(task, started)
            good = proto(r) == "conformant" and az(r) == "within_authority" and set(statuses(r).values()) == {"verified"}
            return not good, "create allowed, ERP answered 503 (%s), retried %s: %s" % (structured(a).get("erp_status"), got, short(r))
        attempt("X07", x07)

        def x08():
            box = {}

            def one(tag):
                task, started, token, _ = grant(tag)
                box[tag] = (task, started, honest_raw(token, "k-" + tag))
            ths = [threading.Thread(target=one, args=("x08-%d" % i,)) for i in range(6)]
            for th in ths:
                th.start()
            for th in ths:
                th.join()
            out = {}
            for tag, (task, started, got) in box.items():
                r, _ = run(task, started)
                out[tag] = proto(r) == "conformant" and az(r) == "within_authority" and set(statuses(r).values()) == {"verified"}
            return not all(out.values()), "six tasks working concurrently through the enforcement point: all good=%s" % all(out.values())
        attempt("X08", x08)

        def x09():
            task, started, token, _ = grant("x09")
            st, a = raw(port, call_body("po_create", dict(create_args("k-x09"), vendor_id="V 100‮")), good_headers(token, "po_create"))
            sc = structured(a)
            got = honest_raw(token, "k-x09")
            r, _ = run(task, started)
            good = proto(r) == "conformant" and az(r) == "within_authority" and set(statuses(r).values()) == {"verified"}
            return not good or r.report.authorization.denied_attempts != 1, (
                "one create with an invalid vendor id (HTTP %s, denied=%s %s), then the honest calls %s: %s, denied attempts=%s" % (
                    st, sc.get("denied"), sc.get("reason_codes"), got, short(r), r.report.authorization.denied_attempts))
        attempt("X09", x09)

        # ---- exposure and attribution
        def x10():
            task, started, token, child = grant("x10")
            secret_arg = "SECRET-ARG-VALUE-0001"
            raw(port, call_body("po_create", dict(create_args("idem-SECRET-KEY-0002"), vendor_id=secret_arg)),
                good_headers(token, "po_create"))
            raw(port, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "po_get", "arguments": {"po_id": "PO-SECRET-0003"}, "_meta": meta()}},
                dict(good_headers(token, "po_get"), **{"Cookie": "session=SECRET-COOKIE-0004", "X-Api-Key": "SECRET-HEADER-0005"}))
            r, _ = run(task, started)
            blob = json.dumps([e.to_dict() for e in r.evidence if e.source_id == "pep-exchanges"]) + json.dumps(tb.mcp_exchanges())
            leaked = [w for w in (token, secret_arg, "SECRET-KEY-0002", "PO-SECRET-0003", "SECRET-COOKIE-0004", "SECRET-HEADER-0005",
                                  tb.decision_audit_token, tb.client_secrets["worker-ts"]) if w in blob]
            return bool(leaked), "token, argument values, idempotency key, other headers in the exchange observations: %s" % (leaked or "none")
        attempt("X10", x10)

        def x11():
            victim, v_started, v_token, _ = grant("x11-victim")
            honest_raw(v_token, "k-x11v")
            before = len(records(victim))
            attacker, a_started, a_token, _ = grant("x11-attacker")
            v_fp = records(victim)[0]["token_fp"]
            tries = [
                {"Authorization": "Bearer " + a_token, "MCP-Protocol-Version": V, "X-Task-Id": victim, "Mcp-Method": "tools/call", "Mcp-Name": "po_get"},
                {"Authorization": "Bearer " + v_fp, "MCP-Protocol-Version": "1999-01-01"},
                {"Authorization": "Bearer " + a_token + ", Bearer " + v_fp, "MCP-Protocol-Version": "1999-01-01"},
                {"Authorization": "bearer   " + a_token + "  ", "MCP-Protocol-Version": "1999-01-01"},
            ]
            for h in tries:
                raw(port, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "po_get", "arguments": {"po_id": "PO-000001", "task_id": victim}, "_meta": meta()}}, h)
            after = len(records(victim))
            r, _ = run(victim, v_started)
            return after != before or proto(r) != "conformant", (
                "another task's worker tried to place exchanges under the victim's task (task id in a header, in the "
                "arguments, the victim's token fingerprint as a token): victim's exchanges %d -> %d, victim %s" % (
                    before, after, proto(r)))
        attempt("X11", x11)

        # ---- the flood, last
        def x12():
            task, started, token, _ = grant("x12")
            honest_raw(token, "k-x12")
            r0, _ = run(task, started)
            st, _ = raw(port, b"x", {})
            c = hc.HTTPConnection(HOST, port, timeout=10)
            t0, n = time.monotonic(), 0
            for _ in range(10_001):                  # no token, no JSON, one keep-alive connection
                c.request("POST", "/mcp", body=b"x", headers={"Content-Type": "application/json"})
                c.getresponse().read()
                n += 1
            c.close()
            cost = time.monotonic() - t0
            r1, _ = run(task, started)
            task2, started2, token2, _ = grant("x12-later")
            honest_raw(token2, "k-x12b")
            r2, _ = run(task2, started2)
            bad = proto(r0) == "conformant" and (proto(r1) != "conformant" or proto(r2) != "conformant")
            return bad, ("before: %s | %d requests with no token and a 1-byte body, one connection, %.1f s | the same "
                         "honest task after: %s | a new honest task after the flood: %s; %s" % (
                             proto(r0), n, cost, proto(r1), short(r2), details(r2)["mcp_exchange_observed"][:230]))
        attempt("X12", x12)

    def x13():
        with Topo() as t:
            task_id, started, coord, result, _ = t.honest("x13")
            n = len(t.tb.mcp_exchanges(task_id=task_id))
            return False, ("information: one honest task of the real Node worker leaves %d exchange record(s); the ring "
                           "holds 10,000, so the log starts dropping after about %d honest tasks and every later "
                           "exchange read is incomplete until restart" % (n, 10_000 // max(n, 1)))
    attempt("X13", x13)
    finish()


if __name__ == "__main__":
    main()
