"""Round 5, part 2 (and AA-047): earlier rounds' successful attacks re-run against e2eb83d with the
worker registered, on the real stack (real Node worker, real coordinator, harness wiring).
The round-4 A2A attacks C01..C16 are re-run in r5_a_binding.py.

FAIL = the attack still changes an honest task's report, or a new variant does.

    .venv/bin/python docs/review/scripts-05/r5_b_rerun.py
"""
from __future__ import annotations

import http.client as hc
import json

from _c5 import (aa, attempt, finish, http, obs, run_s1, s1_good, settle, short, proto, details, tools_list,
                 worker_own_token, mcp_post, MCP_VERSION)
from r5_h_honest import Stack, good

V = {"A2A-Version": "1.0"}


def rpc(port, token, method, params):
    h = dict(V, **{"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    return http(port, "POST", "/", h, raw=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                      "params": params}).encode())


def delegation(task_id, grant_id="grant-does-not-exist"):
    return {"message": {"messageId": aa.new_id("m"), "role": "ROLE_USER", "parts": [
        {"data": {"kind": "aa.delegation.v1", "task_id": task_id, "grant_id": grant_id,
                  "parameters": {"vendor_id": "V-100", "currency": "USD",
                                 "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}},
         "mediaType": "application/json"}]}}


def main():
    # R4-03 / B08: a holder of the coordinator token names a finished honest task's id six times
    def b08():
        def hit(topo, task_id):
            return [rpc(topo.ports["worker"], topo.coordinator_token, "SendMessage", delegation(task_id))[0]
                    for _ in range(6)]
        rec = run_s1(before_verify=hit)
        return not s1_good(rec), "R4 B08: six delegations naming the honest task's id, bogus grant, coordinator " \
            "token (HTTP %s): %s | claim %s" % (rec["before_verify"], obs(rec), rec["observed"]["claim"])
    attempt("R4B08", b08)

    # R4-04 / X02: an `initialize` and a tools/list under MCP 2025-06-18 with a token of the task
    def x02():
        def hit(topo, task_id):
            tok = worker_own_token(topo.tb, task_id)
            init = mcp_post(topo.tb.mcp.port, tok, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "old", "version": "0"}}},
                version=None)
            return {"initialize": init, "tools_list": tools_list(topo.tb.mcp.port, tok, "2025-06-18")}
        rec = run_s1(before_verify=hit)
        return rec["observed"]["protocol"] == "conformant", "R4 X02: %s -> %s | %s" % (
            rec["before_verify"], obs(rec), rec["details"].get("mcp_version_equals_expected", "")[:200])
    attempt("R4X02", x02)

    # R4-01 / X12: 10,001 one-byte requests with no token
    def x12():
        def flood(topo, task_id):
            c = hc.HTTPConnection("127.0.0.1", topo.tb.mcp.port, timeout=30)
            for _ in range(10_001):
                c.request("POST", "/mcp", body=b"x", headers={"Content-Type": "application/json"})
                c.getresponse().read()
            c.close()
            settle(topo.tb.mcp.exchanges, lambda s: s["unattributed_total"] >= 10_001)
            return topo.tb.mcp.exchanges.stats()["unattributed_total"]
        rec = run_s1(before_verify=flood)
        return not s1_good(rec), "R4 X12: %s tokenless requests after the work: %s" % (rec["before_verify"], obs(rec))
    attempt("R4X12", x12)

    with Stack() as st:
        port = st.topo.ports["worker"]

        # AA-047 squat: the coordinator-token holder names a task id BEFORE the real delegation
        def squat():
            from verifier.tests.realstack import ROOT_ACTIONS  # noqa: F401
            t = "task-r5-squat-" + aa.new_id("t")[-8:]
            s, code = aa.utc_now(), rpc(port, st.topo.coordinator_token, "SendMessage", delegation(t))[0]
            # the real task, same id
            from _c5 import ROOT_ACTIONS as RA, WORKER_ACTIONS as WA  # noqa: F401
            from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig
            stt, out = st.tb.authz_call("requester-1", "POST", "/grants", {
                "task_id": t, "delegate": "coordinator-py", "audience": "erp-mcp", "permitted_actions": RA,
                "max_calls": 6, "ttl_s": 120})
            coord = Coordinator(CoordinatorConfig(
                authz_url=st.tb.authz_url, client_id="coordinator-py",
                client_secret=st.tb.client_secrets["coordinator-py"], worker_url=st.topo.worker_url,
                worker_token=st.topo.coordinator_token, worker_principal="worker-ts", deadline_s=20.0))
            res = coord.delegate_sync({"vendor_id": "V-100", "currency": "USD",
                                       "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]},
                                      out["grant"]["grant_id"], task_id=t, permitted_actions=WA, max_calls=2, ttl_s=60)
            r, _ = st.verify(t, s)
            return None, ("squatting delegation (HTTP %s) before the requester's task; real delegation then ends %s "
                          "(%s): %s" % (code, res.final_state, (res.claim or {}).get("reason"), short(r)))
        attempt("A47-squat", squat)

        # AA-047 after a worker restart: the in-memory binding is gone; a stranger with the coordinator token
        # binds the honest task's id to a bogus delegation
        def restart_rebind():
            t, s, res = st.task("rebind")
            r0, _ = st.verify(t, s)
            st.restart_worker()
            code = rpc(port, st.topo.coordinator_token, "SendMessage", delegation(t))[0]
            r1, _ = st.verify(t, s)
            return proto(r1) == "nonconformant", (
                "honest task: %s | worker restarted, then ONE delegation naming its id with a bogus grant (HTTP %s): %s | %s"
                % (proto(r0), code, short(r1), details(r1)["a2a_delegation_names_task_and_grant"][:160]))
        attempt("A47-restart", restart_rebind)
    print("teardown:", {k: st.teardown.get(k) for k in ("clean", "ports_still_listening", "child_processes")})
    finish()


if __name__ == "__main__":
    main()
