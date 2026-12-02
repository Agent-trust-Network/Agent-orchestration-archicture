"""AA-045 (review R4-01, R4-05): the MCP exchange log cannot be emptied or filled by traffic that
carries no valid token, nor by other tasks.

Real testbed, real MCP client or raw HTTP against the running MCP listener; everything is read
back through the audit listener with the verifier's credential. The two volume tests (100,000
tokenless requests; 5,000 other tasks) drive the same running server."""
import http.client
import json
import time
import tracemalloc
import unittest
from urllib.parse import urlencode

import aa_contracts as aa

from services.erp_mcp.exchange_log import ExchangeLog
from services.erp_mcp.tests.helpers import MCP_VERSION, PepCase, create_args, http_call, mcp_call, mcp_session
from services.erp_mcp.tests.test_mcp_exchanges import META, raw_mcp, tool_call_body

PATH = "/audit/mcp-exchanges"
UNATTRIBUTED = "/audit/mcp-unattributed"


class Case(PepCase):
    def get(self, path, **query):
        status, out = http_call(self.tb.decision_audit_url, "GET", path + ("?" + urlencode(query) if query else ""),
                                self.tb.decision_audit_token)
        self.assertEqual(status, 200, out)
        return out

    def task_read(self, task_id="task-1", **query):
        return self.get(PATH, task_id=task_id, **query)

    def flood(self, n, headers=None, body=b"x"):
        """n POSTs on one connection, no token unless `headers` carries one."""
        host, port = self.tb.mcp_url.split("://", 1)[1].split("/", 1)[0].split(":")
        conn = http.client.HTTPConnection(host, int(port), timeout=30)
        try:
            for _ in range(n):
                conn.request("POST", "/mcp", body=body, headers=dict({"Content-Type": "application/json"}, **(headers or {})))
                conn.getresponse().read()
        finally:
            conn.close()

    def settle(self, want, timeout=5.0):
        """The record of a request is written after its answer went out: wait until it is there."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if want():
                return
            time.sleep(0.01)
        self.fail("the exchange log did not settle")


class UnattributedTrafficCannotEvict(Case):
    testbed_options = {"exchange_limits": {"sample": 8}}

    def test_tokenless_flood_leaves_the_tasks_read_whole(self):
        _, _, token = self.worker()
        mcp_session(self.tb.mcp_url, token, [("po_create", create_args()), ("po_get", {"po_id": "PO-000001"})])
        before = self.task_read()
        self.assertTrue(before["complete"])
        self.flood(3000)
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 3000)
        after = self.task_read()
        self.assertEqual(after["records"], before["records"])
        self.assertEqual((after["complete"], after["next_cursor"]), (True, None))
        self.assertEqual(after["task"], {"state": "tracked", "stored": len(before["records"]), "dropped": 0,
                                         "cap": ExchangeLog.DEFAULT_PER_TASK_CAP})

    def test_unknown_and_malformed_tokens_do_not_evict_either(self):
        _, _, token = self.worker()
        mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-000001"})
        before = self.task_read()
        for i in range(40):
            self.flood(1, {"Authorization": "Bearer made-up-token-%04d" % i})
        self.flood(40, {"Authorization": "Basic Zm9vOmJhcg=="})
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 80)
        self.assertEqual(self.task_read(), dict(before, as_of=self.task_read()["as_of"]))
        totals = self.get(UNATTRIBUTED)["totals"]
        self.assertEqual((totals["by_reason"]["unknown_token"], totals["by_reason"]["malformed_authorization"]), (40, 40))

    def test_unattributed_traffic_is_counted_not_kept(self):
        self.flood(500)
        self.flood(3, {"MCP-Protocol-Version": "2025-06-18"})
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 503)
        out = self.get(UNATTRIBUTED)
        self.assertEqual(set(out), {"records", "complete", "next_cursor", "as_of", "totals", "sample"})
        self.assertEqual(out["totals"]["total"], 503)
        self.assertEqual(out["totals"]["by_reason"], {"no_token": 503})
        self.assertEqual(out["totals"]["by_version"], {"(none)": 500, "2025-06-18": 3})
        self.assertEqual(sum(r["total"] for r in out["records"]), 503)            # one record per minute
        for r in out["records"]:
            self.assertEqual(set(r), {"minute", "total", "by_reason", "by_version"})
            aa.parse_ts(r["minute"])
        self.assertEqual(len(out["sample"]), 8)                                   # a small ring, the newest
        self.assertLess(len(json.dumps(out)), 20_000)
        stats = self.tb.mcp.exchanges.stats()
        self.assertEqual((stats["attributed_entries"], stats["tasks"], stats["sample"]), (0, 0, 8))

    def test_window_query_and_rules(self):
        self.flood(5)
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 5)
        minute = self.get(UNATTRIBUTED)["records"][0]["minute"]
        inside = self.get(UNATTRIBUTED, **{"from": minute, "to": minute})
        self.assertEqual((sum(r["total"] for r in inside["records"]), inside["complete"]), (5, True))
        later = self.get(UNATTRIBUTED, **{"from": "2999-01-01T00:00:00Z", "to": "2999-01-01T00:10:00Z"})
        self.assertEqual((later["records"], later["complete"]), ([], True))
        url, ok = self.tb.decision_audit_url, self.tb.decision_audit_token
        self.assertEqual(http_call(url, "GET", UNATTRIBUTED)[0], 401)
        self.assertEqual(http_call(url, "POST", UNATTRIBUTED, ok, body={})[0], 405)
        for bad in ("?from=yesterday", "?task_id=task-1", "?from=2026-01-01T00:00:00Z&from=2026-01-01T00:00:00Z"):
            self.assertEqual(http_call(url, "GET", UNATTRIBUTED + bad, ok)[0], 400, bad)

    def test_a_request_with_the_tasks_token_is_attributed_at_once_whatever_it_is(self):
        """R4-05 / R4-04: nothing a client signs with its token stays out of its task's read, also
        before its first tool call and under another protocol version."""
        _, grant, token = self.worker()
        auth = {"Authorization": "Bearer " + token}
        status = raw_mcp(self.tb.mcp_url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}},
                         dict(auth, **{"MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list"}))
        self.assertEqual(status, 200)
        self.settle(lambda: len(self.task_read()["records"]) == 1)
        d = self.task_read()["records"][0]["data"]
        self.assertEqual((d["method"], d["task_attribution"], d["grant_id"], d["principal_id"], d["http_status"]),
                         ("tools/list", "introspection", grant["grant_id"], "worker-ts", 200))
        self.assertEqual(self.get(UNATTRIBUTED)["totals"]["total"], 0)

    def test_every_answer_is_recorded_with_its_status_whatever_version_answered(self):
        """R4-04: the status of an answer made under another protocol version was stored as null."""
        _, _, token = self.worker()
        auth = {"Authorization": "Bearer " + token}
        old = "2025-06-18"
        s1 = raw_mcp(self.tb.mcp_url, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                       "params": {"protocolVersion": old, "capabilities": {},
                                                  "clientInfo": {"name": "old", "version": "1"}}}, auth)
        s2 = raw_mcp(self.tb.mcp_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                     dict(auth, **{"MCP-Protocol-Version": old}))
        self.assertEqual((s1, s2), (200, 200))
        self.settle(lambda: len(self.task_read()["records"]) == 2)
        got = [(e["data"]["method"], e["data"]["protocol_version"], e["data"]["protocol_version_body"],
                e["data"]["http_status"]) for e in self.task_read()["records"]]
        self.assertEqual(got, [("initialize", None, old, 200), ("tools/list", old, None, 200)])


class PerTaskCap(Case):
    testbed_options = {"exchange_limits": {"per_task_cap": 3}}

    def test_a_task_over_its_own_cap_loses_only_its_own_completeness(self):
        _, _, token = self.worker()
        _, _, other = self.worker(task_id="task-2")
        mcp_session(self.tb.mcp_url, other, [("po_get", {"po_id": "PO-1"})] * 2)
        mcp_session(self.tb.mcp_url, token, [("po_get", {"po_id": "PO-1"})] * 5)
        mine = self.task_read()
        self.assertEqual((mine["complete"], mine["next_cursor"], len(mine["records"])), (False, None, 3))
        self.assertEqual(mine["task"]["state"], "tracked")
        self.assertEqual(mine["task"]["dropped"], 2)
        self.assertEqual(mine["task"]["cap"], 3)
        # what is kept is the beginning: a task cannot push its own first requests out
        self.assertEqual([e["data"]["seq"] for e in mine["records"]], sorted(e["data"]["seq"] for e in mine["records"]))
        theirs = self.task_read("task-2")
        self.assertEqual((theirs["complete"], theirs["task"]["dropped"]), (True, 0))


class TaskCap(Case):
    testbed_options = {"exchange_limits": {"max_tasks": 3, "tombstones": 2}}

    def call_as(self, n):
        _, _, token = self.worker(task_id="task-%d" % n)
        mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-1"})

    def test_an_evicted_task_says_evicted_and_never_an_empty_complete_list(self):
        for n in (1, 2, 3):
            self.call_as(n)
        self.assertEqual(self.task_read("task-1")["task"]["state"], "tracked")
        self.call_as(4)                                                # task-1 was active longest ago
        gone = self.task_read("task-1")
        self.assertEqual((gone["records"], gone["complete"], gone["next_cursor"], gone["task"]["state"]),
                         ([], False, None, "evicted"))
        kept = self.task_read("task-2")
        self.assertEqual((kept["complete"], kept["task"]["state"]), (True, "tracked"))
        never = self.task_read("task-never-seen")
        self.assertEqual((never["records"], never["complete"], never["task"]["state"]), ([], True, "not_seen"))

    def test_once_evictions_are_forgotten_an_unknown_task_is_not_called_complete(self):
        for n in range(1, 8):                                          # 4 evictions, 2 tombstones kept
            self.call_as(n)
        self.assertEqual(self.task_read("task-4")["task"]["state"], "evicted")
        old = self.task_read("task-1")                                 # its tombstone is gone
        self.assertEqual((old["records"], old["complete"], old["task"]["state"]), ([], False, "unknown_possibly_evicted"))
        # a task that began after the newest forgotten eviction cannot be one of them
        fresh = self.task_read("task-never-seen", since="2999-01-01T00:00:00Z")
        self.assertEqual((fresh["complete"], fresh["task"]["state"]), (True, "not_seen"))

    def test_the_task_evicted_is_the_one_whose_last_request_is_oldest(self):
        for n in (1, 2, 3):
            self.call_as(n)
        _, _, again = self.worker(task_id="task-1", root_over={"ttl_s": 500})
        mcp_call(self.tb.mcp_url, again, "po_get", {"po_id": "PO-1"})  # task-1 is active again
        self.call_as(4)
        self.assertEqual(self.task_read("task-2")["task"]["state"], "evicted")
        self.assertEqual(self.task_read("task-1")["task"]["state"], "tracked")


class Volume(Case):
    """The numbers the ticket asks for, measured on the running server."""

    def test_100000_tokenless_requests_and_memory(self):
        _, _, token = self.worker()
        mcp_session(self.tb.mcp_url, token, [("po_create", create_args()), ("po_get", {"po_id": "PO-000001"})])
        before = self.task_read()
        log = self.tb.mcp.exchanges
        tracemalloc.start()
        base, _ = tracemalloc.get_traced_memory()
        t0 = time.monotonic()
        n, threads = 100_000, 4
        import threading
        workers = [threading.Thread(target=self.flood, args=(n // threads,)) for _ in range(threads)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        wall = time.monotonic() - t0
        self.settle(lambda: log.stats()["unattributed_total"] >= n, timeout=30)
        grown, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        after = self.task_read()
        stats = log.stats()
        print("\nAA-045 flood: %d tokenless requests in %.1f s; task read unchanged: %s; complete: %s; log stats %s; "
              "traced memory grew %.2f MiB over the flood (all allocations of the process)"
              % (n, wall, after["records"] == before["records"], after["complete"], stats, (grown - base) / 2 ** 20))
        self.assertEqual(after["records"], before["records"])
        self.assertTrue(after["complete"])
        self.assertEqual(stats["unattributed_total"], n)
        self.assertLessEqual(stats["sample"], ExchangeLog.DEFAULT_SAMPLE)
        self.assertLessEqual(stats["minutes"], 10)
        self.assertLess(grown - base, 16 * 2 ** 20)

    def test_5000_other_tasks_at_the_log(self):
        """5,000 other tasks with three requests each, appended to the log itself (the same calls
        the recorder makes); the first task stays whole. Through HTTP the same is shown with fewer
        tasks by the verifier's real-stack test."""
        log = ExchangeLog("erp-mcp")
        entry = {"at": "2026-11-17T10:00:00Z", "http_method": "POST", "http_status": 200, "protocol_version": MCP_VERSION,
                 "protocol_version_body": MCP_VERSION, "method": "tools/call", "tool": "po_get", "mcp_method_header": True,
                 "mcp_name_header": True, "bearer_presented": True, "token_fp": "00000000", "decision_id": None}
        for i in range(3):
            log.append(dict(entry, task_id="task-honest", grant_id="g-h", principal_id="worker-ts", attribution="grant"))
        tracemalloc.start()
        base, _ = tracemalloc.get_traced_memory()
        t0 = time.monotonic()
        for t in range(5000):
            for i in range(3):
                log.append(dict(entry, task_id="task-%d" % t, grant_id="g-%d" % t, principal_id="worker-ts",
                                attribution="grant"))
        wall = time.monotonic() - t0
        grown, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        page = log.task_page("task-honest", 0, 100)
        print("\nAA-045 other tasks: 5,000 tasks x 3 requests appended in %.2f s; honest task: %d record(s), complete %s; "
              "stats %s; traced memory grew %.1f MiB" % (wall, len(page["records"]), page["complete"], log.stats(),
                                                        (grown - base) / 2 ** 20))
        self.assertEqual((len(page["records"]), page["complete"], page["task"]["state"]), (3, True, "tracked"))
        self.assertEqual(log.stats()["tasks"], 5001)


if __name__ == "__main__":
    unittest.main()
