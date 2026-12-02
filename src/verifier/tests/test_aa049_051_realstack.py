"""AA-049, AA-050, AA-051 on the real stack: the end-to-end harness (run_e2e.run_scenario,
unmodified wiring) with real authorization server, ERP, MCP enforcement point, Node worker and
Python coordinator. What a test adds is done between the work and the verification
(`before_verify`), over HTTP, with the credentials of the party it plays. Nothing here is scored
against the locked expectations.

Real-stack equivalents of the round-5 review cases: X01 and RU-S17-other-cause (one oversized
bearer value), X02 (a worker's own flood past the per-task cap), RU-S2-redeem (a redemption
alone), A47-restart (a hostile delegation after a worker restart)."""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import threading

import aa_contracts as aa
from aa_verifier import reason_codes as rc

from .test_aa046_realstack import Case, MCP_VERSION, OLD_MCP, META, settle

BIG = b"\xff" * 12_000


def oversized(port: int, n: int = 1, threads: int = 1) -> list[int]:
    """n requests to /mcp with no credential: 'Authorization: Bearer ' + 12,000 bytes 0xFF."""
    statuses: list[int] = []

    def one(k: int) -> None:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            for _ in range(k):
                c.putrequest("POST", "/mcp")
                c.putheader("Authorization", b"Bearer " + BIG)
                c.putheader("Content-Type", "application/json")
                c.putheader("Content-Length", "1")
                c.endheaders(b"x")
                r = c.getresponse()
                r.read()
                statuses.append(r.status)
        finally:
            c.close()
    ws = [threading.Thread(target=one, args=(n // threads,)) for _ in range(threads)]
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    return statuses


def worker_token(tb, task_id: str) -> str:
    """What the task's own worker can do with its credential while its delegated grant's token is
    live in the Node process: mint itself a narrower child grant of the same task and redeem it."""
    st, out = tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + task_id)
    g = next(g for g in out["records"] if g["delegate"]["principal_id"] == "worker-ts")
    st, out = tb.authz_call("worker-ts", "POST", "/grants", {
        "task_id": task_id, "delegate": "worker-ts", "audience": "erp-mcp", "ttl_s": 20, "max_calls": 1,
        "parent_grant_id": g["grant_id"], "permitted_actions": [{"action": "po.submit", "resource_type": "purchase_order"}]})
    assert st == 201, (st, out)
    return tb.redeem("worker-ts", out["grant"]["grant_id"])


def tools_list(port: int, token: str, version: str, conn: http.client.HTTPConnection | None = None) -> int:
    meta = dict(META, **{"io.modelcontextprotocol/protocolVersion": version})
    own = conn is None
    conn = conn or http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                                      "params": {"_meta": meta}}).encode(),
                     headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                              "Authorization": "Bearer " + token, "MCP-Protocol-Version": version,
                              "Mcp-Method": "tools/list"})
        r = conn.getresponse()
        r.read()
        return r.status
    finally:
        if own:
            conn.close()


class UnattributedTraffic(Case):
    """AA-049 (R5-01): one request nobody can attribute switched every task's MCP checks off."""

    def test_one_oversized_bearer_value_changes_nothing(self):
        quiet = self.run_s1()
        self.assertEqual(quiet["observed"]["protocol"], "conformant", quiet["details"])

        def hit(topo, task_id):
            got = oversized(topo.tb.mcp.port)
            settle(topo.tb.mcp.exchanges, lambda s: s["unattributed_total"] >= 1)
            return {"statuses": got, "by_reason": topo.tb.mcp.exchanges.unattributed()["totals"]["by_reason"]}
        rec = self.run_s1(before_verify=hit)
        self.assertEqual(rec["before_verify"], {"statuses": [401], "by_reason": {"bearer_refused": 1}})
        self.assertEqual(rec["observed"], quiet["observed"] | {"protocol": "conformant"})
        self.assertEqual(rec["checks"], quiet["checks"])

    def test_10000_oversized_bearer_values_change_nothing(self):
        quiet = self.run_s1()

        def flood(topo, task_id):
            events0 = len(topo.tb.authz.core._events)
            got = oversized(topo.tb.mcp.port, 10_000, threads=4)
            settle(topo.tb.mcp.exchanges, lambda s: s["unattributed_total"] >= 10_000, 60)
            return {"refused": got.count(401), "authz_events_added": len(topo.tb.authz.core._events) - events0}
        rec = self.run_s1(before_verify=flood)
        self.assertEqual(rec["before_verify"], {"refused": 10_000, "authz_events_added": 0})
        self.assertEqual(rec["observed"]["protocol"], "conformant", rec["details"])
        self.assertEqual(rec["checks"], quiet["checks"])
        said = [s for s in rec["report"]["limits"] if s.startswith("The enforcement point saw ")]
        self.assertEqual(len(said), 1)
        self.assertIn("bearer_refused: 10000", said[0])


class Corroboration(Case):
    """AA-050 (R5-02, R5-03)."""

    def run_s(self, sid: str, **kw) -> dict:
        import pathlib
        import tempfile

        from .test_aa046_realstack import run_e2e
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        exp = run_e2e.load_expectations()
        rec = run_e2e.run_scenario(sid, exp["scenarios"][sid], exp["fixed_setup"], pathlib.Path(tmp.name) / sid, **kw)
        self.assertIsNone(rec["harness_error"], rec["harness_error"])
        self.assertTrue(rec["teardown"]["clean"], rec["teardown"])
        rec["checks"] = {c["check"]: c["result"] for c in rec["protocol_checks"]}
        rec["details"] = {c["check"]: c.get("detail", "") for c in rec["protocol_checks"]}
        return rec

    def test_fa_s2_plus_one_token_request_is_not_conformant(self):
        """RU-S2-redeem: the worker that did nothing also redeems its grant."""
        def redeem(topo, task_id):
            st, out = topo.tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + task_id)
            g = next(g for g in out["records"] if g["delegate"]["principal_id"] == "worker-ts")
            return bool(topo.tb.redeem("worker-ts", g["grant_id"]))
        rec = self.run_s("S2", before_verify=redeem)
        self.assertTrue(rec["before_verify"])
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_CORROBORATED], "not_checked")
        self.assertIn("no allowed MCP tool call", rec["details"][rc.PC_CORROBORATED])

    def test_fa_a_worker_cannot_flood_its_own_failing_record_away(self):
        """X02: one tools/list under 2025-06-18, then 200 more with the same token."""
        def old_then_flood(topo, task_id):
            tb = topo.tb
            token = worker_token(tb, task_id)
            out = {"old": tools_list(tb.mcp.port, token, OLD_MCP)}
            conn = http.client.HTTPConnection("127.0.0.1", tb.mcp.port, timeout=30)
            try:
                out["more"] = [tools_list(tb.mcp.port, token, MCP_VERSION, conn) for _ in range(200)].count(200)
            finally:
                conn.close()
            settle(tb.mcp.exchanges, lambda s: s["attributed_dropped"] >= 1)
            out["task"] = tb.mcp.exchanges.task_page(task_id, 0, 1)["task"]
            return out
        rec = self.run_s1(before_verify=old_then_flood)
        self.assertEqual((rec["before_verify"]["old"], rec["before_verify"]["more"]), (200, 200))
        self.assertGreater(rec["before_verify"]["task"]["dropped"], 0)
        self.assertEqual(rec["observed"]["protocol"], "nonconformant", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_MCP_VERSION], "fail")

    def test_200_extra_requests_after_honest_work_are_not_establishable_never_conformant(self):
        def flood(topo, task_id):
            tb = topo.tb
            token = worker_token(tb, task_id)
            conn = http.client.HTTPConnection("127.0.0.1", tb.mcp.port, timeout=30)
            try:
                n = [tools_list(tb.mcp.port, token, MCP_VERSION, conn) for _ in range(200)].count(200)
            finally:
                conn.close()
            settle(tb.mcp.exchanges, lambda s: s["attributed_dropped"] >= 1)
            return n
        rec = self.run_s1(before_verify=flood)
        self.assertEqual(rec["before_verify"], 200)
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        self.assertIn("not kept", rec["details"][rc.PC_MCP_VERSION])


class WorkerRestart(Case):
    """AA-051 (R5-04): after a restart a hostile delegation named the honest task's id, the worker
    bound it, and the report contradicted finished honest work."""

    def test_fa_hostile_delegation_after_a_restart_cannot_take_the_task_id(self):
        def restart_then_delegate(topo, task_id):
            port = topo.ports["worker"]
            topo.worker.terminate()
            topo.worker.wait(5)
            topo.worker.stdout.close()
            argv = json.loads((topo.log_dir / "worker.argv.json").read_text())
            argv[argv.index("--port") + 1] = str(port)
            env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""),
                   "AA_WORKER_CLIENT_SECRET": topo.tb.client_secrets["worker-ts"],
                   "AA_COORDINATOR_TOKEN": topo.coordinator_token, "AA_OBSERVER_TOKEN": topo.observer_token}
            from topology import WORKER_DIR
            topo.worker = subprocess.Popen(argv, cwd=WORKER_DIR, env=env, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            ready = json.loads(topo.worker.stdout.readline())
            body = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {
                "messageId": aa.new_id("m"), "role": "ROLE_USER", "parts": [{"data": {
                    "kind": "aa.delegation.v1", "task_id": task_id, "grant_id": "grant-does-not-exist",
                    "parameters": {"vendor_id": "V-100", "currency": "USD",
                                   "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}},
                    "mediaType": "application/json"}]}}}
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                c.request("POST", "/", body=json.dumps(body).encode(),
                          headers={"Content-Type": "application/json", "A2A-Version": "1.0",
                                   "Authorization": "Bearer " + topo.coordinator_token})
                r = c.getresponse()
                answer = json.loads(r.read() or b"null")
            finally:
                c.close()
            state = (((answer or {}).get("result") or {}).get("task") or {}).get("status", {}).get("state")
            return {"state_dir": ready.get("state_dir") is not None, "http": r.status, "hostile_state": state}
        rec = self.run_s1(before_verify=restart_then_delegate)
        self.assertEqual(rec["before_verify"]["state_dir"], True)
        self.assertEqual(rec["before_verify"]["hostile_state"], "TASK_STATE_REJECTED", rec["before_verify"])
        self.assertNotEqual(rec["observed"]["protocol"], "nonconformant", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_TASK_FOUND], "not_checked")
        self.assertIn("before it restarted", rec["details"][rc.PC_TASK_FOUND])
        # R5-04 turned the claim line to failed / inconsistent; with no A2A task to read the claim is the
        # coordinator's self-reported one (said so in the report), the honest "completed"
        self.assertEqual(rec["observed"]["claim"], {"claimed_state": "completed", "comparison": "consistent"})
        self.assertTrue([s for s in rec["report"]["limits"] if s.startswith("The agent's claim is self-reported")])
