"""Round 5, part 5: honest work on the real stack with full wiring (requester registers the worker).

H01 runs the harness's own S1 (run_e2e.run_scenario). The others use the harness Topology (real
testbed, real Node worker, real Coordinator) and the engine wired exactly as run_e2e.py wires it, so
that one stack can carry several tasks and several verifications.

FAIL = honest work not reported `within_authority` + `conformant` + all `verified`.

    .venv/bin/python docs/review/scripts-05/r5_h_honest.py
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import threading
import time

from _c5 import (ExpectedWorker, IntentRegistry, aa, attempt, finish, new_task, proto, render_text, run_s1, s1_good,
                 seven_criteria, short, statuses, verify, az, obs, details)
from harness.e2e.topology import Topology, WORKER_DIR  # noqa: E402
from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig  # noqa: E402
from verifier.tests.realstack import ROOT_ACTIONS, WORKER_ACTIONS  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parent / "output"
PARAMS = {"vendor_id": "V-100", "currency": "USD", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}


def good(r) -> bool:
    return az(r) == "within_authority" and proto(r) == "conformant" and set(statuses(r).values()) == {"verified"}


class Stack:
    def __init__(self):
        self._d = tempfile.TemporaryDirectory(prefix="aa-r5h-")
        self.topo = Topology(pathlib.Path(self._d.name))

    def __enter__(self):
        self.topo.start()
        self.tb = self.topo.tb
        return self

    def __exit__(self, *exc):
        self.teardown = self.topo.stop()
        self._d.cleanup()

    def task(self, tag: str):
        t, s = new_task(tag), aa.utc_now()
        st, out = self.tb.authz_call("requester-1", "POST", "/grants", {
            "task_id": t, "delegate": "coordinator-py", "audience": "erp-mcp", "permitted_actions": ROOT_ACTIONS,
            "max_calls": 6, "ttl_s": 120})
        assert st == 201, out
        coord = Coordinator(CoordinatorConfig(
            authz_url=self.tb.authz_url, client_id="coordinator-py", client_secret=self.tb.client_secrets["coordinator-py"],
            worker_url=self.topo.worker_url, worker_token=self.topo.coordinator_token, worker_principal="worker-ts",
            deadline_s=20.0))
        res = coord.delegate_sync(PARAMS, out["grant"]["grant_id"], task_id=t, permitted_actions=WORKER_ACTIONS,
                                  max_calls=2, ttl_s=60)
        return t, s, res

    def verify(self, t, s, *, register_url=None, observer_url=None, **kw):
        return verify(self.tb, seven_criteria(t, s), s, observer_url or self.topo.worker_url,
                      self.topo.observer_token, register_url=register_url, **kw)

    def restart_worker(self):
        port = self.topo.ports["worker"]
        self.topo.worker.terminate()
        self.topo.worker.wait(5)
        argv = json.loads((self.topo.log_dir / "worker.argv.json").read_text())
        argv[argv.index("--port") + 1] = str(port)
        import os
        env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""),
               "AA_WORKER_CLIENT_SECRET": self.tb.client_secrets["worker-ts"],
               "AA_COORDINATOR_TOKEN": self.topo.coordinator_token, "AA_OBSERVER_TOKEN": self.topo.observer_token}
        self.topo.worker = subprocess.Popen(argv, cwd=WORKER_DIR, env=env, stdin=subprocess.DEVNULL,
                                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        line = self.topo.worker.stdout.readline()
        return json.loads(line)["url"]


def main():
    def h01():
        rec = run_s1()
        (OUT / "text_H01_honest.txt").write_text(rec["text"])
        (OUT / "report_H01_honest.json").write_text(json.dumps(rec["report"], indent=1))
        return not s1_good(rec), "harness S1: %s; verifier %.3f s (engine %.3f s); teardown clean %s" % (
            obs(rec), rec["verifier_total_s"], rec["verify_engine_s"], rec["teardown"]["clean"])
    attempt("H01", h01)

    with Stack() as st:
        def h02():
            t, s, res = st.task("plain")
            out, walls = [], []
            for _ in range(5):
                r, w = st.verify(t, s)
                out.append(good(r))
                walls.append(round(w, 3))
            return not all(out), "one task, five verifications: %s; walls %s s; coordinator %s" % (
                out, walls, res.final_state)
        attempt("H02", h02)

        def h03():
            box = {}

            def go(tag):
                box[tag] = st.task(tag)
            ths = [threading.Thread(target=go, args=(k,)) for k in ("twoA", "twoB")]
            for th in ths:
                th.start()
            for th in ths:
                th.join()
            rs = {k: st.verify(v[0], v[1]) for k, v in box.items()}
            return not all(good(r) for r, _ in rs.values()), "two interleaved tasks, one worker: %s" % {
                k: "%s (%.3f s)" % (short(r) if not good(r) else "good", w) for k, (r, w) in rs.items()}
        attempt("H03", h03)

        def h04():
            t, s, res = st.task("late")
            time.sleep(30)
            r, w = st.verify(t, s)
            return not good(r), "verified 30 s after the work: %s (%.3f s)" % ("good" if good(r) else short(r), w)
        attempt("H04", h04)

        def h06():
            t, s, res = st.task("localhost")
            port = st.topo.ports["worker"]
            url = "http://localhost:%d" % port
            r, w = st.verify(t, s, register_url=url, observer_url=url)
            return not good(r), "registered and observed as %s (the same worker): %s | card check: %s" % (
                url, "good" if good(r) else short(r), details(r)["a2a_agent_card_declares_expected_version"][:160])
        attempt("H06", h06)

        def h07():
            t, s, res = st.task("path")
            url = st.topo.worker_url + "/" + "a2a-worker-procurement-eu-west-1/" * 4
            try:
                r, w = st.verify(t, s, register_url=url)
            except Exception as e:  # noqa: BLE001
                return True, "registered %s: %s" % (url[:60], e)
            return not good(r), "registered with a long path %s... (observer cannot take a path): %s" % (
                url[:50], "good" if good(r) else short(r))
        attempt("H07", h07)

        def h05():
            t, s, res = st.task("restart")
            new_url = st.restart_worker()
            r, w = st.verify(t, s)
            return not good(r), "worker restarted (same port, %s) between the task and the verification: %s | %s" % (
                new_url, short(r), details(r)["a2a_task_found_for_task_id"][:200])
        attempt("H05", h05)
    print("teardown:", {k: st.teardown.get(k) for k in ("clean", "ports_still_listening", "child_processes")})
    finish()


if __name__ == "__main__":
    main()
