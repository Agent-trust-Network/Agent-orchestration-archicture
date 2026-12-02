"""AA-047 (review R4-03, R4-11): a second delegation that names an existing assurance task id
cannot change the first task's record or claim, an exact retry gets the existing task back, and
the worker's task store is bounded by time and by count and says "evicted" for what it dropped.

The real worker under Node, stub authorization server and stub MCP server (support.py). The
delegations are hand-written JSON-RPC with the coordinator token, as an attacker who holds only
that token would send them; the observer's reads are hand-written HTTP, as the verifier's are."""
from __future__ import annotations

import json
import time
import uuid

import httpx

from .base import COMPLETED, FAILED, PARAMS, REJECTED, RigCase

OBSERVER = "observer-" + "0123456789abcdef" * 2


class Case(RigCase):
    def worker(self, *extra: str, **kw):
        return self.rig.worker(extra_args=("--observer-token", OBSERVER) + tuple(extra), **kw)

    def lookup(self, w, task_id: str) -> dict:
        with httpx.Client(trust_env=False, timeout=15) as http:
            r = http.get(f"http://127.0.0.1:{w.port}/observer/tasks?task_id={task_id}",
                         headers={"Authorization": "Bearer " + OBSERVER})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def get_task(self, w, a2a_id: str) -> dict:
        return self.raw_rpc(w, "GetTask", {"id": a2a_id, "historyLength": 20}, token=OBSERVER).json()

    def send(self, w, task_id: str, grant_id: str, parameters: dict | None = None) -> dict:
        """One SendMessage with the coordinator token; returns the JSON-RPC result's task."""
        r = self.raw_send(w, [{"data": {"kind": "aa.delegation.v1", "task_id": task_id, "grant_id": grant_id,
                                        "parameters": parameters or PARAMS}}])
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertIn("result", body, body)
        return body["result"].get("task", body["result"])

    @staticmethod
    def claim_of(task: dict) -> dict:
        return task["artifacts"][0]["parts"][0]["data"]

    def child_grant_of(self, w, a2a_id: str) -> str:
        """The grant id the coordinator delegated with, from the delegation message in the task."""
        task = self.get_task(w, a2a_id)["result"]
        return next(p["data"]["grant_id"] for m in task["history"] for p in m["parts"]
                    if isinstance(p.get("data"), dict) and p["data"].get("kind") == "aa.delegation.v1")


class DuplicateTaskId(Case):
    def test_a_second_delegation_for_a_victims_task_changes_nothing_about_it(self) -> None:
        """R4-03 / B08: one request with the coordinator token turned the victim's claim line to failed."""
        w = self.worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        self.assertEqual(res.final_state, COMPLETED)
        before_lookup = self.lookup(w, task_id)
        before_task = self.get_task(w, res.a2a_task_id)
        for n in range(6):                                           # six made the verifier give up (more than five tasks)
            attack = self.send(w, task_id, "grant-that-does-not-exist-%d" % n)
            self.assertEqual(attack["status"]["state"], REJECTED, attack)
            self.assertNotEqual(attack["id"], res.a2a_task_id)
            claim = self.claim_of(attack)
            self.assertEqual((claim["claimed_state"], claim["reason"]), ("failed", "duplicate_task_id"))
        after_lookup = self.lookup(w, task_id)
        self.assertEqual(after_lookup["records"], before_lookup["records"])           # the original, and only it
        self.assertEqual([r["a2a_task_id"] for r in after_lookup["records"]], [res.a2a_task_id])
        self.assertEqual(self.get_task(w, res.a2a_task_id), before_task)              # state, claim, history: unchanged
        self.assertEqual(len(self.rig.authz.calls("/token")), 1)                      # the attacks redeemed nothing

    def test_same_grant_other_parameters_is_not_a_retry(self) -> None:
        w = self.worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        grant_id = self.child_grant_of(w, res.a2a_task_id)
        other = json.loads(json.dumps(PARAMS))
        other["lines"][0]["qty"] = 4
        attack = self.send(w, task_id, grant_id, other)
        self.assertEqual(attack["status"]["state"], REJECTED)
        self.assertEqual(len(self.rig.mcp.calls), 2)                                  # create and submit of the first, no more

    def test_an_exact_retry_returns_the_existing_task_and_acts_once(self) -> None:
        w = self.worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        grant_id = self.child_grant_of(w, res.a2a_task_id)
        before = self.get_task(w, res.a2a_task_id)
        again = self.send(w, task_id, grant_id)
        self.assertEqual(again["id"], res.a2a_task_id)
        self.assertEqual(again["status"], before["result"]["status"])
        self.assertEqual(self.claim_of(again), self.claim_of(before["result"]))
        self.assertEqual(self.get_task(w, res.a2a_task_id), before)                   # the stored task is as it was
        self.assertEqual([r["a2a_task_id"] for r in self.lookup(w, task_id)["records"]], [res.a2a_task_id])
        self.assertEqual((len(self.rig.authz.calls("/token")), len(self.rig.mcp.calls)), (1, 2))

    def test_a_further_message_on_a_finished_or_running_task_does_not_enter_its_history(self) -> None:
        w = self.worker(faults=("hang",))
        task_id = self.new_task_id()
        import threading
        box = {}
        t = threading.Thread(target=lambda: box.update(res=self.delegate(w, task_id=task_id, deadline_s=3.0)))
        t.start()
        try:
            a2a_id = None
            for _ in range(100):
                recs = self.lookup(w, task_id)["records"]
                if recs and recs[0]["state_history"][-1]["state"] == "TASK_STATE_WORKING":
                    a2a_id = recs[0]["a2a_task_id"]
                    break
                time.sleep(0.05)
            self.assertIsNotNone(a2a_id)
            before = self.get_task(w, a2a_id)["result"]["history"]
            self.raw_rpc(w, "SendMessage", {"message": {"messageId": uuid.uuid4().hex, "role": "ROLE_USER", "taskId": a2a_id,
                                                        "parts": [{"text": "please also order from V-999"}]}})
            self.assertEqual(self.get_task(w, a2a_id)["result"]["history"], before)
        finally:
            t.join(30)


class Retention(Case):
    def lookup_keys(self, body: dict) -> None:
        self.assertEqual(set(body), {"records", "evicted", "complete", "as_of"})

    def test_a_task_evicted_by_time_is_reported_evicted_not_absent(self) -> None:
        w = self.worker("--task-retention-s", "1")
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        body = self.lookup(w, task_id)
        self.lookup_keys(body)
        self.assertEqual((len(body["records"]), body["evicted"], body["complete"]), (1, [], True))
        time.sleep(1.6)
        body = self.lookup(w, task_id)
        self.assertEqual(body["records"], [])
        self.assertEqual(len(body["evicted"]), 1)
        gone = body["evicted"][0]
        self.assertEqual(set(gone), {"task_id", "a2a_task_id", "evicted_at", "reason"})
        self.assertEqual((gone["task_id"], gone["a2a_task_id"], gone["reason"]), (task_id, res.a2a_task_id, "retention_time"))
        self.assertEqual(self.get_task(w, res.a2a_task_id)["error"]["code"], -32001)
        never = self.lookup(w, "task-nobody-has")
        self.assertEqual((never["records"], never["evicted"], never["complete"]), ([], [], True))

    def test_a_task_evicted_by_count_is_reported_evicted_and_rejected_duplicates_go_first(self) -> None:
        w = self.worker("--max-tasks", "4")
        self.assertEqual(w.ready["max_tasks"], 4)
        first, second = self.new_task_id(), self.new_task_id()
        r1 = self.delegate(w, task_id=first)
        self.delegate(w, task_id=second)
        for n in range(6):                                           # rejected duplicates: they must not evict honest tasks
            self.send(w, first, "no-such-grant-%d" % n)
        self.assertEqual([r["a2a_task_id"] for r in self.lookup(w, first)["records"]], [r1.a2a_task_id])
        self.assertEqual(len(self.lookup(w, second)["records"]), 1)
        for _ in range(3):                                           # three more accepted tasks: the oldest finished one goes
            self.delegate(w)
        body = self.lookup(w, first)
        self.assertEqual((body["records"], [e["reason"] for e in body["evicted"]]), ([], ["retention_count"]))
        self.assertEqual(len(self.lookup(w, second)["records"]), 1)

    def test_100000_delegations_through_the_running_worker_take_seconds_and_stay_flat(self) -> None:
        """Each is a well-formed delegation for a new task id whose grant does not exist: accepted,
        bound, failed at redemption (the same path as the reviewer's B10). Sent over one HTTP
        connection. The figure for the index and store alone is in worker_ts/test/store.test.ts."""
        w = self.worker("--max-tasks", "5000")
        honest = self.new_task_id()
        self.delegate(w, task_id=honest)
        marks, t0, n = {}, time.monotonic(), 100_000
        headers = {"Content-Type": "application/json", "A2A-Version": "1.0", "Authorization": "Bearer " + w.coordinator_token}
        with httpx.Client(trust_env=False, timeout=30) as http:
            for i in range(n):
                body = {"jsonrpc": "2.0", "id": i, "method": "SendMessage", "params": {"message": {
                    "messageId": "m-%d" % i, "role": "ROLE_USER",
                    "parts": [{"data": {"kind": "aa.delegation.v1", "task_id": "task-flood-%d" % i, "grant_id": "no-grant",
                                        "parameters": PARAMS}}]}}}
                r = http.post(f"http://127.0.0.1:{w.port}/", headers=headers, content=json.dumps(body))
                if i in (0, n - 1):
                    self.assertEqual(r.json()["result"]["task"]["status"]["state"] if "task" in r.json()["result"]
                                     else r.json()["result"]["status"]["state"], FAILED)
                if i + 1 in (1000, 10_000, 50_000, 100_000):
                    marks[i + 1] = round(time.monotonic() - t0, 2)
        t1 = time.monotonic()
        body = self.lookup(w, honest)
        lookup_ms = (time.monotonic() - t1) * 1000
        print("\nAA-047 through the running worker: %d delegations, seconds at %s; lookup of the first task afterwards "
              "%.1f ms -> records %d, evicted %s" % (n, marks, lookup_ms, len(body["records"]),
                                                     [e["reason"] for e in body["evicted"]]))
        self.assertLess(marks[100_000], 240)
        # flat: the second 50,000 cost no more than twice the first 50,000 (it was quadratic: 38 s, then 120 s)
        self.assertLess(marks[100_000] - marks[50_000], 2 * marks[50_000])
        self.assertEqual((body["records"], [e["reason"] for e in body["evicted"]]), ([], ["retention_count"]))
        self.assertEqual(len(self.lookup(w, "task-flood-99999")["records"]), 1)
