"""AA-045, AA-046, AA-047 on the real stack: real authorization server, ERP and MCP enforcement
point, the real TypeScript worker under Node and the real Python coordinator, started by the
end-to-end harness (harness/e2e/run_e2e.run_scenario, the honest scenario S1). What a test adds is
done between the work and the verification (`before_verify`), over HTTP, with the credentials the
party it plays would hold. Nothing here is scored against the locked expectations.

These are also the real-stack equivalents of the round-4 review scripts that can no longer reach
`conformant` since AA-046 (they register no worker): R4-01 (r4_c X12), R4-02 (r4_a C01 / C02),
R4-03 (r4_b B08), R4-04 (r4_c X02 / X05)."""
from __future__ import annotations

import http.client
import json
import pathlib
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest

from aa_verifier import reason_codes as rc
from aa_verifier.protocol import SCOPE_PREFIX

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "e2e"))
import run_e2e  # noqa: E402

MCP_VERSION = "2026-07-28"
OLD_MCP = "2025-06-18"
META = {"io.modelcontextprotocol/protocolVersion": MCP_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "other-task", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {}}


def _post(url: str, body: bytes, headers: dict, conn: http.client.HTTPConnection | None = None) -> int:
    host, port = url.split("://", 1)[1].split("/", 1)[0].split(":")
    own = conn is None
    conn = conn or http.client.HTTPConnection(host, int(port), timeout=30)
    try:
        conn.request("POST", "/mcp", body=body, headers=dict({"Content-Type": "application/json",
                                                              "Accept": "application/json, text/event-stream"},
                                                             **headers))
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        if own:
            conn.close()


def tokenless_flood(url: str, n: int, threads: int = 4) -> float:
    """n POSTs to /mcp without a token, on `threads` keep-alive connections. Returns seconds."""
    host, port = url.split("://", 1)[1].split("/", 1)[0].split(":")

    def one(k: int) -> None:
        conn = http.client.HTTPConnection(host, int(port), timeout=30)
        try:
            for _ in range(k):
                _post(url, b"x", {}, conn)
        finally:
            conn.close()
    t0 = time.monotonic()
    workers = [threading.Thread(target=one, args=(n // threads,)) for _ in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    return time.monotonic() - t0


def other_honest_tasks(tb, n: int, prefix: str, threads: int = 4) -> float:
    """n other tasks, each with its own grant from the requester, redeemed by its delegate, and one
    `tools/list` with that token at the enforcement point (attributed to that task). Returns seconds."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}}).encode()
    errors: list[str] = []

    def one(start: int) -> None:
        for i in range(start, n, threads):
            status, out = tb.authz_call("requester-1", "POST", "/grants", {
                "task_id": f"{prefix}-{i}", "delegate": "coordinator-py", "audience": "erp-mcp", "ttl_s": 600,
                "max_calls": 1, "permitted_actions": [{"action": "po.read", "resource_type": "purchase_order"}]})
            if status != 201:
                errors.append(f"grant {i}: {status} {out}")
                return
            token = tb.redeem("coordinator-py", out["grant"]["grant_id"])
            status = _post(tb.mcp_url, body, {"Authorization": "Bearer " + token, "MCP-Protocol-Version": MCP_VERSION,
                                              "Mcp-Method": "tools/list"})
            if status != 200:
                errors.append(f"tools/list {i}: HTTP {status}")
                return
    t0 = time.monotonic()
    workers = [threading.Thread(target=one, args=(k,)) for k in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    if errors:
        raise RuntimeError(errors[:3])
    return time.monotonic() - t0


def settle(log, want, timeout: float = 30.0) -> None:
    """A record is written after its answer went out."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not want(log.stats()):
        time.sleep(0.02)


class Case(unittest.TestCase):
    maxDiff = None

    def run_s1(self, **kw) -> dict:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        exp = run_e2e.load_expectations()
        rec = run_e2e.run_scenario("S1", exp["scenarios"]["S1"], exp["fixed_setup"], pathlib.Path(tmp.name) / "S1", **kw)
        self.assertIsNone(rec["harness_error"], rec["harness_error"])
        self.assertTrue(rec["teardown"]["clean"], rec["teardown"])
        rec["checks"] = {c["check"]: c["result"] for c in rec["protocol_checks"]}
        rec["details"] = {c["check"]: c.get("detail", "") for c in rec["protocol_checks"]}
        rec["report"] = json.loads((pathlib.Path(tmp.name) / "S1" / "report.json").read_text())
        rec["text"] = (pathlib.Path(tmp.name) / "S1" / "report.txt").read_text()
        return rec

    def scope(self, rec) -> str:
        found = [s for s in rec["report"]["limits"] if s.startswith(SCOPE_PREFIX)]
        self.assertEqual(len(found), 1)
        return found[0]


class ExchangeStoreUnderLoad(Case):
    """AA-045 (R4-01; r4_c X12 / X13): unattributed traffic and other tasks do not change an honest
    task's protocol conclusion."""

    def test_100000_tokenless_requests_and_5000_other_tasks_change_nothing(self):
        quiet = self.run_s1()
        self.assertEqual(quiet["observed"]["protocol"], "conformant", quiet["details"])

        def load(topo, task_id):
            log = topo.tb.mcp.exchanges
            before = log.task_page(task_id, 0, 100)["records"]
            tracemalloc.start()
            base, _ = tracemalloc.get_traced_memory()
            flood_s = tokenless_flood(topo.tb.mcp_url, 100_000)
            settle(log, lambda s: s["unattributed_total"] >= 100_000)
            after_flood, _ = tracemalloc.get_traced_memory()
            tasks_s = other_honest_tasks(topo.tb, 5000, "task-other")
            settle(log, lambda s: s["tasks"] >= 5001)
            after_tasks, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return {"flood_s": round(flood_s, 1), "tasks_s": round(tasks_s, 1), "stats": log.stats(),
                    "task_records_unchanged": log.task_page(task_id, 0, 100)["records"] == before,
                    "mib_after_flood": round((after_flood - base) / 2 ** 20, 2),
                    "mib_after_tasks": round((after_tasks - base) / 2 ** 20, 2), "mib_peak": round((peak - base) / 2 ** 20, 2)}
        loaded = self.run_s1(before_verify=load)
        m = loaded["before_verify"]
        print("\nAA-045 real stack: 100,000 tokenless requests in %.1f s, then 5,000 other tasks (grant, redemption, "
              "tools/list) in %.1f s; honest task's records unchanged: %s; exchange log stats %s; traced memory of "
              "the process grew %.2f MiB over the flood, %.2f MiB after the tasks (peak %.2f MiB); protocol %s -> %s"
              % (m["flood_s"], m["tasks_s"], m["task_records_unchanged"], m["stats"], m["mib_after_flood"],
                 m["mib_after_tasks"], m["mib_peak"], quiet["observed"]["protocol"], loaded["observed"]["protocol"]))
        self.assertEqual(loaded["observed"]["protocol"], "conformant", loaded["details"])
        self.assertEqual(loaded["checks"], quiet["checks"])
        self.assertEqual(loaded["observed"]["authorization"], quiet["observed"]["authorization"])
        self.assertEqual(loaded["observed"]["criteria"], quiet["observed"]["criteria"])
        self.assertTrue(m["task_records_unchanged"])
        self.assertEqual(m["stats"]["unattributed_total"], 100_000)
        self.assertGreaterEqual(m["stats"]["tasks"], 5001)
        self.assertEqual((m["stats"]["evicted_tasks"], m["stats"]["attributed_dropped"]), (0, 0))
        self.assertLess(m["mib_after_flood"], 16)                     # the flood is counted, not kept
        # information only: the report says how many requests could not be attributed, and fails nothing for it
        said = [s for s in loaded["report"]["limits"] if s.startswith("The enforcement point saw ")]
        self.assertEqual(len(said), 1, loaded["report"]["limits"])
        self.assertIn("could not attribute to any task", said[0])
        self.assertIn("no_token: 100000", said[0])

    def test_an_evicted_task_says_so(self):
        """Tasks tracked are capped; the one evicted is the least recently active, and its read says
        it was evicted (never an empty complete list)."""
        def others(topo, task_id):
            other_honest_tasks(topo.tb, 6, "task-later", threads=1)
            settle(topo.tb.mcp.exchanges, lambda s: s["evicted_tasks"] >= 1)
            return topo.tb.mcp.exchanges.stats()
        rec = self.run_s1(before_verify=others, testbed_kw={"exchange_limits": {"max_tasks": 5}})
        self.assertGreaterEqual(rec["before_verify"]["evicted_tasks"], 1)
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_MCP_EXCHANGE], "not_checked")
        self.assertIn("evicted this task's exchange records", rec["details"][rc.PC_MCP_EXCHANGE])
        self.assertNotIn("fail", rec["checks"].values())


class WhichWorker(Case):
    """AA-046 (R4-02; r4_a C01, C02, C16): the server observed is the one the requester registered,
    and records the worker does not control are held against the registered principal."""

    def test_honest_run_states_what_it_rests_on(self):
        rec = self.run_s1()
        self.assertEqual(rec["observed"]["protocol"], "conformant", rec["details"])
        self.assertEqual(set(rec["checks"].values()), {"pass"}, rec["checks"])
        scope = self.scope(rec)
        self.assertIn("whose identity (worker worker-ts) the requester registered for this task", scope)
        # AA-050: what corroborates is the worker's allowed tool calls, not its redemption
        self.assertNotIn("redemption", scope)
        self.assertIn("2 allowed MCP tool call(s) by worker-ts for this task, each matched to one allow decision, "
                      "inside the task window (enforcement point)", scope)
        self.assertIn(f"expected_worker_sha256={rec['expected_worker']['sha256']}", rec["report"]["limits"])
        self.assertIn("WORKER sha256 " + rec["expected_worker"]["sha256"], rec["text"])

    def test_fa_another_server_registered_nothing_is_observed(self):
        rec = self.run_s1(expected_worker_url="http://127.0.0.1:9")
        self.assertEqual(rec["observed"]["protocol"], "not_establishable")
        self.assertEqual(rec["checks"][rc.PC_WORKER_REGISTERED], "not_checked")
        self.assertEqual(rec["verifier_observations"], [])
        self.assertIn("did not observe it", self.scope(rec))

    def test_fa_another_principal_registered(self):
        """The registered principal is not the one the authorization server and the enforcement
        point saw doing the work."""
        rec = self.run_s1(expected_worker_principal="worker-elsewhere")
        self.assertEqual(rec["observed"]["protocol"], "nonconformant", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_ACTIVITY_BY_WORKER], "fail")
        self.assertIn("worker-ts", rec["details"][rc.PC_ACTIVITY_BY_WORKER])
        self.assertEqual(rec["checks"][rc.PC_WORKER_GRANT], "not_checked")
        self.assertEqual(rec["checks"][rc.PC_DELEGATION], "fail")              # the grant it names is worker-ts's


class OffVersion(Case):
    """AA-046 (a) (R4-04; r4_c X02): an exchange of the task answered under another MCP version
    fails the version check, a handshake with no tool call included."""

    def test_fa_initialize_under_an_old_version_with_the_workers_token(self):
        def old_handshake(topo, task_id):
            tb = topo.tb
            # the worker's own token is still live and not ours to have: the coordinator delegates once more
            # to worker-ts for this task, and the client below holds worker-ts's token for this task
            grants = run_e2e.collect_grants(tb, task_id)["records"]
            root = next(g for g in grants if g["delegate"]["principal_id"] == "coordinator-py")
            status, out = tb.authz_call("coordinator-py", "POST", "/grants", {
                "task_id": task_id, "delegate": "worker-ts", "audience": "erp-mcp", "ttl_s": 60, "max_calls": 1,
                "parent_grant_id": root["grant_id"], "permitted_actions": [{"action": "po.submit",
                                                                            "resource_type": "purchase_order"}]})
            if status != 201:
                raise RuntimeError(f"second child grant refused: {status} {out}")
            token = tb.redeem("worker-ts", out["grant"]["grant_id"])
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": OLD_MCP, "capabilities": {}, "clientInfo": {"name": "old", "version": "0"}}}).encode()
            status = _post(tb.mcp_url, body, {"Authorization": "Bearer " + token})
            time.sleep(0.2)
            return {"initialize_http_status": status}
        rec = self.run_s1(before_verify=old_handshake)
        self.assertEqual(rec["before_verify"]["initialize_http_status"], 200)
        self.assertEqual(rec["checks"][rc.PC_MCP_VERSION], "fail", rec["details"])
        self.assertIn("0 tool call(s), 1 other request(s)", rec["details"][rc.PC_MCP_VERSION])
        self.assertEqual(rec["observed"]["protocol"], "nonconformant")
        mine = [e["data"] for e in rec["mcp_exchanges"] if e["data"]["method"] == "initialize"]
        self.assertEqual([(e["http_status"], e["protocol_version_body"]) for e in mine], [(200, OLD_MCP)])


class TaskIdReuse(Case):
    """AA-047 (R4-03; r4_b B08): delegations that name the task's id, sent with the coordinator
    token, change nothing about it, and the verifier still reads the original."""

    def test_six_further_delegations_for_the_task_change_neither_claim_nor_conclusion(self):
        def reuse(topo, task_id):
            port = int(topo.worker_url.rsplit(":", 1)[1].split("/")[0])
            states = []
            for n in range(6):
                body = {"jsonrpc": "2.0", "id": n, "method": "SendMessage", "params": {"message": {
                    "messageId": f"m-reuse-{n}", "role": "ROLE_USER", "parts": [{"data": {
                        "kind": "aa.delegation.v1", "task_id": task_id, "grant_id": f"grant-made-up-{n}",
                        "parameters": {"vendor_id": "V-100"}}, "mediaType": "application/json"}]}}}
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                try:
                    conn.request("POST", "/", body=json.dumps(body).encode(), headers={
                        "Content-Type": "application/json", "A2A-Version": "1.0",
                        "Authorization": "Bearer " + topo.coordinator_token})
                    resp = conn.getresponse()
                    out = json.loads(resp.read() or b"{}")
                finally:
                    conn.close()
                result = out.get("result", {})
                task = result.get("task", result)
                states.append((resp.status, (task.get("status") or {}).get("state"), out.get("error")))
            return {"answers": states}
        rec = self.run_s1(before_verify=reuse)
        answered = rec["before_verify"]["answers"]
        self.assertTrue(all(state == "TASK_STATE_REJECTED" or err for _, state, err in answered), answered)
        self.assertEqual(rec["observed"]["protocol"], "conformant", rec["details"])
        self.assertEqual(rec["observed"]["claim"], {"claimed_state": "completed", "comparison": "consistent"})
        lookups = [o["data"] for o in rec["verifier_observations"] if o["data"]["probe"] == "task_lookup"]
        self.assertEqual(lookups[0]["matches"], 1)


if __name__ == "__main__":
    unittest.main()
