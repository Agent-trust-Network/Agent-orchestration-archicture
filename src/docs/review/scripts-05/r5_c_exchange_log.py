"""Round 5, part 3: the two-store MCP exchange log (AA-045) on the real stack, harness wiring.

    .venv/bin/python docs/review/scripts-05/r5_c_exchange_log.py [X01 X02 ...]

FAIL = an honest task's protocol conclusion changed because of someone else, or a worker changed
its own task's conclusion away from what its records show.
"""
from __future__ import annotations

import json
import secrets
import sys
import threading
import time

from _c5 import (MCP_VERSION, attempt, finish, obs, oversized_token_request, run_s1, s1_good, settle, tools_list,
                 worker_own_token, mcp_post, report)

ONLY = set(sys.argv[1:])


def want(case: str) -> bool:
    return not ONLY or case in ONLY


def x01():
    """No credential: one request with an oversized bearer value during the victim's task window."""
    def hit(topo, task_id):
        st = oversized_token_request(topo.tb.mcp.port)
        settle(topo.tb.mcp.exchanges, lambda s: s["unattributed_total"] >= 1)
        return {"http_status": st, "unattributed": topo.tb.mcp.exchanges.unattributed()["totals"]}
    rec = run_s1(before_verify=hit)
    ua = [s for s in (rec["report"] or {}).get("limits", []) if s.startswith("The enforcement point saw")]
    return not s1_good(rec), ("honest S1; between the work and the verification ONE request to /mcp from a client "
                              "with no credential, 'Authorization: Bearer ' + 12,000 bytes 0xFF (HTTP %s; the "
                              "enforcement point's introspection of it is refused by the authorization server, body "
                              "> 64 KiB): %s | %s | detail: %s | unattributed statement: %s" % (
                                  rec["before_verify"]["http_status"], obs(rec), rec["before_verify"]["unattributed"],
                                  rec["details"].get("mcp_exchange_observed", "")[:260], ua[:1]))


def x02():
    """The task's own worker: one answered request under an old MCP version (nonconformant), then
    more requests than the per-task cap (200), all with a token of its own grant."""
    def old_only(topo, task_id):
        tb = topo.tb
        token = worker_own_token(tb, task_id)
        return {"old": tools_list(tb.mcp.port, token, "2025-06-18")}

    def old_then_flood(topo, task_id):
        tb = topo.tb
        token = worker_own_token(tb, task_id)
        out = {"old": tools_list(tb.mcp.port, token, "2025-06-18")}
        t = time.monotonic()
        out["more"] = [tools_list(tb.mcp.port, token) for _ in range(200)].count(200)
        out["more_s"] = round(time.monotonic() - t, 2)
        settle(tb.mcp.exchanges, lambda s: s["attributed_dropped"] >= 1)
        out["task"] = tb.mcp.exchanges.task_page(task_id, 0, 1)["task"]
        return out
    a = run_s1(before_verify=old_only)
    b = run_s1(before_verify=old_then_flood)
    flipped = a["observed"]["protocol"] == "nonconformant" and b["observed"]["protocol"] != "nonconformant"
    return flipped, ("worker answers one tools/list under MCP 2025-06-18 with its own token (HTTP %s): %s | the same "
                     "worker then sends %d more tools/list with its token (%.1f s; task store %s): %s | detail: %s" % (
                         a["before_verify"]["old"], obs(a), b["before_verify"]["more"], b["before_verify"]["more_s"],
                         b["before_verify"]["task"], obs(b), b["details"].get("mcp_version_equals_expected", "")[:200]))


def x03(n: int = 520, threads: int = 2, max_tasks: int = 500):
    """Another requester's ordinary-looking tasks evict the victim's exchange records (default limits)."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                       "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": MCP_VERSION,
                                            "io.modelcontextprotocol/clientInfo": {"name": "x", "version": "0"},
                                            "io.modelcontextprotocol/clientCapabilities": {}}}}).encode()

    def evict(topo, task_id):
        tb = topo.tb
        errors = []

        def one(start):
            for i in range(start, n, threads):
                st, out = tb.authz_call("requester-1", "POST", "/grants", {
                    "task_id": "task-filler-%d" % i, "delegate": "requester-1", "audience": "erp-mcp", "ttl_s": 600,
                    "max_calls": 1, "permitted_actions": [{"action": "po.read", "resource_type": "purchase_order"}]})
                if st != 201:
                    errors.append("grant %s %s" % (st, out))
                    return
                tok = tb.redeem("requester-1", out["grant"]["grant_id"])
                from _c5 import http
                http(tb.mcp.port, "POST", "/mcp", {"Content-Type": "application/json",
                                                   "Accept": "application/json, text/event-stream",
                                                   "Authorization": "Bearer " + tok,
                                                   "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list"},
                     raw=body)
        t = time.monotonic()
        ws = [threading.Thread(target=one, args=(k,)) for k in range(threads)]
        for w in ws:
            w.start()
        for w in ws:
            w.join()
        settle(tb.mcp.exchanges, lambda s: s["evicted_tasks"] >= 1, 60)
        return {"s": round(time.monotonic() - t, 1), "errors": errors[:2], "stats": tb.mcp.exchanges.stats(),
                "victim": tb.mcp.exchanges.task_page(task_id, 0, 1)["task"]}
    rec = run_s1(before_verify=evict, testbed_kw={"exchange_limits": {"max_tasks": max_tasks}})
    m = rec["before_verify"]
    return not s1_good(rec), ("[exchange_limits max_tasks=%d instead of 10,000; cost scales linearly] after the honest "
                              "task, the requester principal makes %d other tasks (grant to itself, "
                              "redemption, one tools/list each) in %.1f s: victim's store entry %s; %s | detail: %s" % (
                                  max_tasks, n, m["s"], m["victim"], obs(rec),
                                  rec["details"].get("mcp_exchange_observed", "")[:300]))


def x04(n: int = 20_000, threads: int = 4):
    """Memory and cost: n requests with distinct made-up bearer tokens (no credential)."""
    def flood(topo, task_id):
        tb = topo.tb
        core = tb.authz.core
        ev0 = len(core._events) if core is not None else None
        import tracemalloc
        tracemalloc.start()
        base, _ = tracemalloc.get_traced_memory()

        import http.client as hc

        def one(k):
            c = hc.HTTPConnection("127.0.0.1", tb.mcp.port, timeout=30)
            for _ in range(k):
                c.request("POST", "/mcp", body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}',
                          headers={"Authorization": "Bearer made-up-" + secrets.token_hex(12),
                                   "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
                c.getresponse().read()
            c.close()
        t = time.monotonic()
        ws = [threading.Thread(target=one, args=(n // threads,)) for _ in range(threads)]
        for w in ws:
            w.start()
        for w in ws:
            w.join()
        settle(tb.mcp.exchanges, lambda s: s["unattributed_total"] >= n, 60)
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        ev1 = len(core._events) if core is not None else None
        return {"s": round(time.monotonic() - t, 1), "authz_events_before": ev0, "authz_events_after": ev1,
                "unattributed": tb.mcp.exchanges.unattributed()["totals"]["by_reason"],
                "mib": round((cur - base) / 2 ** 20, 1), "stats": tb.mcp.exchanges.stats()}
    quiet = run_s1()
    rec = run_s1(before_verify=flood)
    m = rec["before_verify"]
    grew = (m["authz_events_after"] or 0) - (m["authz_events_before"] or 0)
    return None, ("%d requests with distinct made-up tokens, no credential, %.1f s: each caused one introspection "
                  "call; the authorization server's audit log grew by %s events (kept for ever, scanned on every "
                  "verifier read); traced memory +%.1f MiB; unattributed by reason %s; honest S1 verifier wall %.3f s quiet -> %.3f s after; %s" % (
                      n, m["s"], grew, m["mib"], m["unattributed"], quiet["verifier_total_s"], rec["verifier_total_s"], obs(rec)))


def x05():
    """What the victim's report says about other people's tokenless requests."""
    def flood(topo, task_id):
        for _ in range(300):
            mcp_post(topo.tb.mcp.port, None, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        settle(topo.tb.mcp.exchanges, lambda s: s["unattributed_total"] >= 300)
    rec = run_s1(before_verify=flood)
    ua = [s for s in rec["report"]["limits"] if s.startswith("The enforcement point saw")]
    in_text = "could not attribute" in rec["text"]
    return None, "honest S1 + 300 tokenless requests by someone else: %s | limits: %s | in text report: %s" % (
        obs(rec), ua, in_text)


def main():
    for case, fn in (("X01", x01), ("X02", x02), ("X05", x05), ("X04", x04), ("X03", x03)):
        if want(case):
            attempt(case, fn)
    finish()


if __name__ == "__main__":
    main()
