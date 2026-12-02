"""AA-019: the worker's read-only observer credential (the verifier's), the lookup of an A2A task
by the assurance task id, task retention, and the coordinator's field-name fix (F-02).

The real worker under Node; the coordinator delegates as in the other tests; the observer's calls
are hand-written HTTP, as the verifier's are (it uses no A2A SDK)."""
from __future__ import annotations

import json
import time
import uuid

import httpx

from .base import COMPLETED, PARAMS, RigCase, SUBMITTED, WORKING

OBSERVER = "observer-" + "0123456789abcdef" * 2


class ObserverRole(RigCase):
    def worker(self, **kw):
        extra = tuple(kw.pop("extra_args", ())) + ("--observer-token", kw.pop("observer_token", OBSERVER))
        return self.rig.worker(extra_args=extra, **kw)

    def get(self, w, path: str, token: str | None = OBSERVER) -> httpx.Response:
        headers = {"Authorization": "Bearer " + token} if token is not None else {}
        with httpx.Client(trust_env=False, timeout=15) as http:
            return http.get(f"http://127.0.0.1:{w.port}{path}", headers=headers)

    def lookup(self, w, task_id: str) -> dict:
        r = self.get(w, "/observer/tasks?task_id=" + task_id)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.headers["content-type"].startswith("application/json"))
        body = r.json()
        self.assertEqual(set(body), {"records", "evicted", "complete", "as_of"})
        return body

    def test_observer_reads_the_task_and_its_state_history(self) -> None:
        w = self.worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        self.assertEqual(res.final_state, COMPLETED)                      # the coordinator token still works
        body = self.lookup(w, task_id)
        self.assertIs(body["complete"], True)
        self.assertEqual(len(body["records"]), 1)
        rec = body["records"][0]
        self.assertEqual(set(rec), {"task_id", "a2a_task_id", "context_id", "created_at", "state_history"})
        self.assertEqual((rec["task_id"], rec["a2a_task_id"]), (task_id, res.a2a_task_id))
        self.assertEqual([s["state"] for s in rec["state_history"]], [SUBMITTED, WORKING, COMPLETED])
        ats = [s["at"] for s in rec["state_history"]]
        self.assertEqual(ats, sorted(ats))
        got = self.raw_rpc(w, "GetTask", {"id": res.a2a_task_id, "historyLength": 5}, token=OBSERVER)
        self.assertEqual(got.status_code, 200)
        task = got.json()["result"]
        self.assertEqual(task["status"]["state"], COMPLETED)
        claim = task["artifacts"][0]["parts"][0]["data"]
        self.assertEqual((claim["kind"], claim["task_id"], claim["claimed_state"]), ("aa.claim.v1", task_id, "completed"))
        self.assertEqual(self.get(w, "/.well-known/agent-card.json", token=None).status_code, 200)
        # historyLength is honoured on the wire (it trims the message history; A2A has no history of states)
        self.assertGreaterEqual(len(task["history"]), 1)
        none = self.raw_rpc(w, "GetTask", {"id": res.a2a_task_id, "historyLength": 0}, token=OBSERVER).json()["result"]
        self.assertEqual(none.get("history", []), [])
        self.assertTrue(all("state" not in m for m in task["history"]))

    def test_observer_cannot_send_cancel_or_do_anything_but_get_task(self) -> None:
        w = self.worker(faults=("hang",))
        task_id = self.new_task_id()
        part = [{"data": {"kind": "aa.delegation.v1", "task_id": task_id, "grant_id": "g", "parameters": PARAMS}}]
        r = self.raw_send(w, part, token=OBSERVER)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json(), {"error": "forbidden_for_observer"})
        self.assertEqual(self.lookup(w, task_id)["records"], [])          # nothing was created
        self.assert_nothing_reached_backends()
        # a task the coordinator started and that is still running
        res_box = {}
        import threading
        t = threading.Thread(target=lambda: res_box.update(res=self.delegate(w, task_id=task_id, deadline_s=4.0)))
        t.start()
        try:
            a2a_id = None
            for _ in range(100):
                recs = self.lookup(w, task_id)["records"]
                if recs and recs[0]["state_history"][-1]["state"] == WORKING:
                    a2a_id = recs[0]["a2a_task_id"]
                    break
                time.sleep(0.05)
            self.assertIsNotNone(a2a_id, "the task never reached working")
            for method, params in (("CancelTask", {"id": a2a_id}), ("ListTasks", {}),
                                   ("SendStreamingMessage", {"message": {"messageId": uuid.uuid4().hex, "role": "ROLE_USER",
                                                                         "parts": part}}),
                                   ("SubscribeToTask", {"id": a2a_id}), ("NoSuchMethod", {})):
                with self.subTest(method=method):
                    r = self.raw_rpc(w, method, params, token=OBSERVER)
                    self.assertEqual(r.status_code, 403, r.text)
            still = self.raw_rpc(w, "GetTask", {"id": a2a_id}, token=OBSERVER).json()["result"]
            self.assertEqual(still["status"]["state"], WORKING)           # the observer's cancel did nothing
            # a batch must not smuggle another method past the check
            with httpx.Client(trust_env=False, timeout=15) as http:
                r = http.post(f"http://127.0.0.1:{w.port}/", headers={
                    "Authorization": "Bearer " + OBSERVER, "A2A-Version": "1.0", "Content-Type": "application/json"},
                    content=json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": a2a_id}},
                                        {"jsonrpc": "2.0", "id": 2, "method": "CancelTask", "params": {"id": a2a_id}}]))
            self.assertEqual(r.status_code, 403)
        finally:
            t.join(30)
        self.assertEqual(res_box["res"].final_state, "TASK_STATE_CANCELED")      # by the coordinator, at its deadline

    def test_lookup_is_for_the_observer_only(self) -> None:
        w = self.worker()
        task_id = self.new_task_id()
        self.delegate(w, task_id=task_id)
        path = "/observer/tasks?task_id=" + task_id
        self.assertEqual(self.get(w, path, token=None).status_code, 401)
        self.assertEqual(self.get(w, path, token="wrong-" + "x" * 30).status_code, 401)
        self.assertEqual(self.get(w, path, token=w.coordinator_token).status_code, 403)
        for bad in ("/observer/tasks", "/observer/tasks?task_id=", "/observer/tasks?task_id=a&task_id=b",
                    "/observer/tasks?task_id=a&x=1", "/observer/tasks?task_id=" + "x" * 300):
            self.assertEqual(self.get(w, bad).status_code, 400, bad)
        self.assertEqual(self.lookup(w, "task-nobody-has")["records"], [])
        with httpx.Client(trust_env=False, timeout=15) as http:
            r = http.post(f"http://127.0.0.1:{w.port}/observer/tasks?task_id={task_id}",
                          headers={"Authorization": "Bearer " + OBSERVER, "Content-Type": "application/json"}, content="{}")
        self.assertIn(r.status_code, (403, 404, 405))

    def test_worker_without_an_observer_token_has_no_observer(self) -> None:
        w = self.rig.worker()
        self.assertEqual(self.get(w, "/observer/tasks?task_id=t").status_code, 401)
        self.assertEqual(self.get(w, "/observer/tasks?task_id=t", token=w.coordinator_token).status_code, 403)
        self.assertEqual(self.raw_rpc(w, "GetTask", {"id": "x"}, token=OBSERVER).status_code, 401)

    def test_observer_token_must_differ_from_the_coordinators_and_be_long_enough(self) -> None:
        for token, why in (("short", "16 characters"), ("__same__", "differ")):
            with self.subTest(token=token):
                with self.assertRaises(RuntimeError) as cm:
                    if token == "__same__":
                        self.rig.worker(coordinator_token=OBSERVER, extra_args=("--observer-token", OBSERVER))
                    else:
                        self.rig.worker(extra_args=("--observer-token", token))
                self.assertIn(why, str(cm.exception))

    def test_finished_tasks_are_kept_for_the_retention_and_then_dropped(self) -> None:
        w = self.worker(extra_args=("--task-retention-s", "1"))
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        self.assertEqual(len(self.lookup(w, task_id)["records"]), 1)
        self.assertIn("result", self.raw_rpc(w, "GetTask", {"id": res.a2a_task_id}, token=OBSERVER).json())
        time.sleep(1.6)
        self.assertEqual(self.lookup(w, task_id)["records"], [])
        self.assertEqual(self.raw_rpc(w, "GetTask", {"id": res.a2a_task_id}, token=OBSERVER).json()["error"]["code"], -32001)

    def test_f02_coordinator_records_a2a_version_and_keeps_the_old_key(self) -> None:
        w = self.worker()
        res = self.delegate(w)
        seen = [o["data"] for o in res.observations if o["kind"] in ("a2a_task_state", "a2a_agent_card")]
        self.assertTrue(seen)
        for data in seen:
            self.assertEqual((data["a2a_version"], data["a2a_version_sent"]), ("1.0", "1.0"))
