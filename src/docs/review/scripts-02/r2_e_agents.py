"""AA-012 round 2, part E: the agents (not covered in round 1).

    .venv/bin/python docs/review/scripts-02/r2_e_agents.py          (needs node; about 1 minute)

Real TypeScript worker (node subprocess, started exactly as harness/e2e/topology.py starts it),
real Python coordinator, real authorization server / ERP / MCP enforcement point. A small fake
A2A server of my own plays a malicious worker for the Agent Card cases.

PASS = the control held. FAIL = the attack succeeded.
"""
from __future__ import annotations

import http.client
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from _common02 import (CHILD_ACTIONS, PEP, PO, ROOT, Stack, aa, all_good, attempt, az, e2e_intent, finish, new_task,
                       outcome, statuses, summary)

from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig
from topology import Topology, http_json

PARAMS = {"vendor_id": "V-100", "currency": "USD", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}


def stack_of(topo) -> Stack:
    s = Stack.__new__(Stack)
    s.tb = topo.tb
    return s


def coordinator(topo, logs, **over) -> Coordinator:
    tb = topo.tb
    kw = dict(authz_url=tb.authz_url, client_id="coordinator-py", client_secret=tb.client_secrets["coordinator-py"],
              worker_url=topo.worker_url, worker_token=topo.coordinator_token, worker_principal="worker-ts",
              deadline_s=15.0, observations_dir=str(logs / "coordinator"))
    kw.update(over)
    return Coordinator(CoordinatorConfig(**kw))


# ------------------------------------------------------------------ E01: completed after a deny or an MCP error?
def e01():
    logs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e01_"))
    topo = Topology(logs).start()
    out = {}
    try:
        s, tb = stack_of(topo), topo.tb
        coord = coordinator(topo, logs)

        def run(name, params=PARAMS, pre=None, **grant_kw):
            task = new_task("e01")
            root = s.root(task)
            if pre:
                pre(root)
            kw = dict(permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
            kw.update(grant_kw)
            r = coord.delegate_sync(params, root["grant_id"], task_id=task, **kw)
            tb.erp.reset_faults()
            orders = [o for o in tb.erp_orders() if o["stamped_task_id"] == task]
            out[name] = "%s claim=%s ok=%s (%s) orders=%s" % (
                (r.final_state or "none").replace("TASK_STATE_", ""), (r.claim or {}).get("claimed_state"), r.ok,
                r.error, [o["status"] for o in orders])
            return r.final_state == "TASK_STATE_COMPLETED" or (r.claim or {}).get("claimed_state") == "completed" or r.ok

        bad = []
        if run("create denied (vendor not in grant)", dict(PARAMS, vendor_id="V-102")):
            bad.append("create denied")
        if run("create denied (amount over the limit)", dict(PARAMS, lines=[{"sku": "SKU-1", "qty": 3, "unit_minor": 9000000}])):
            bad.append("amount")
        if run("submit denied (budget of one call)", max_calls=1):
            bad.append("submit denied")
        if run("ERP write fails once with 503", pre=lambda root: tb.erp.set_faults(fail_next_n=1)):
            bad.append("erp 503 on create")
        if run("ERP fails the submit with 503", pre=lambda root: tb.erp.set_faults(error_rate=0.0) and None or
               threading.Thread(target=_fail_after_first_order, args=(tb,), daemon=True).start()):
            bad.append("erp 503 on submit")
        if run("root grant revoked before the worker redeems",
               pre=lambda root: tb.authz_call("requester-1", "POST", "/grants/%s/revoke" % root["grant_id"])):
            bad.append("revoked")
        if run("action po.submit missing from the grant", permitted_actions=CHILD_ACTIONS[:1]):
            bad.append("submit not granted")
        return bool(bad), "; ".join("%s -> %s" % kv for kv in out.items())
    finally:
        topo.stop()


def _fail_after_first_order(tb):
    """Arms `fail_next_n=1` as soon as the ERP holds a new draft order, so that the submit fails."""
    start = len(tb.erp_orders())
    end = time.monotonic() + 10
    while time.monotonic() < end:
        if len(tb.erp_orders()) > start:
            tb.erp.set_faults(fail_next_n=1)
            return
        time.sleep(0.002)


# ------------------------------------------------------------------ E02: secrets anywhere?
def e02():
    logs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e02_"))
    captured = {}
    topo = Topology(logs, proxy_on_token=lambda answer: captured.setdefault("access_token", answer.get("access_token"))).start()
    try:
        s, tb = stack_of(topo), topo.tb
        coord = coordinator(topo, logs)
        task = new_task("e02")
        started = aa.utc_now()
        root = s.root(task)
        ok = coord.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
        # a second task that fails, so error paths are in the logs too
        task2 = new_task("e02b")
        root2 = s.root(task2)
        bad = coord.delegate_sync(dict(PARAMS, vendor_id="V-102"), root2["grant_id"], task_id=task2,
                                  permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
        auth = {"Authorization": "Bearer " + topo.coordinator_token, "A2A-Version": "1.0"}
        blobs = {}
        for name, r in (("ok", ok), ("failed", bad)):
            blobs["delegation_result." + name] = json.dumps(r.to_dict())
            st, body = http_json(topo.ports["worker"], "POST", "/", headers=auth,
                                 body={"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": r.a2a_task_id}})
            blobs["a2a.GetTask." + name] = json.dumps(body)
        st, card = http_json(topo.ports["worker"], "GET", "/.well-known/agent-card.json")
        blobs["agent_card"] = json.dumps(card)
        blobs["decision_log"] = json.dumps(tb.enforcer.log.all())
        blobs["authz_events"] = json.dumps(tb.authz.events())
        erp = {"Authorization": "Bearer " + tb.erp_audit_token}
        for path in ("/audit/purchase-orders", "/audit/change-log", "/audit/denials"):
            blobs["erp" + path] = json.dumps(http_json(tb.erp.audit_port, "GET", path, headers=erp)[1])
        res = s.verify(e2e_intent(task, started), started,
                       observations=tuple(aa.ExecutionObservation.from_dict(o) for o in coord.observations(task)))
        blobs["report"] = json.dumps(res.report.to_dict())
        blobs["evidence"] = json.dumps([e.to_dict() for e in res.evidence])
        ps = subprocess.run(["ps", "-o", "command=", "-p", str(topo.worker.pid)], capture_output=True, text=True).stdout
        blobs["worker process command line (ps)"] = ps
        secrets_ = dict(tb.client_secrets)
        secrets_.update(coordinator_token=topo.coordinator_token, erp_audit_token=tb.erp_audit_token,
                        decision_audit_token=tb.decision_audit_token, access_token=captured.get("access_token") or "")
    finally:
        topo.stop()
    for f in logs.rglob("*"):                               # worker stderr, argv, ready line, observation files
        if f.is_file():
            blobs["file:" + str(f.relative_to(logs))] = f.read_text(errors="replace")
    hits = []
    for sname, value in secrets_.items():
        if not value:
            continue
        for bname, text in blobs.items():
            if value in text:
                hits.append("%s in %s" % (sname, bname))
    return bool(hits) or not captured.get("access_token"), "%d secrets searched in %d artefacts (%d KB); access token captured for the search: %s; hits: %s" % (
        len([v for v in secrets_.values() if v]), len(blobs), sum(map(len, blobs.values())) // 1000,
        bool(captured.get("access_token")), hits or "none")


# ------------------------------------------------------------------ E03: observation file path tricks
def e03():
    base = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e03_"))
    obs_dir = base / "inner" / "obs"
    obs_dir.mkdir(parents=True)
    coord = Coordinator(CoordinatorConfig(authz_url="http://127.0.0.1:9", client_id="coordinator-py",
                                          client_secret="x" * 20, worker_url="http://127.0.0.1:9",
                                          worker_token="y" * 20, observations_dir=str(obs_dir)))
    ids = ["../escape", "../../escape2", "/etc/aa-escape", "a/b", "..", ".", ".hidden", "x" * 5000, "nul\x00byte",
           "con", "a\\b", "~root", "%2e%2e%2f", "task\nnewline", "sha256-" + "0" * 64, "", " "]
    outside, errors = [], []
    for tid in ids:
        try:
            p = coord._persist(tid, [])
            if p and pathlib.Path(p).resolve().parent != obs_dir.resolve():
                outside.append(tid[:20])
        except Exception as exc:  # noqa: BLE001
            errors.append("%r: %s" % (tid[:12], type(exc).__name__))
    stray = [str(f.relative_to(base)) for f in base.rglob("*") if f.is_file() and f.parent != obs_dir]
    # collisions: a hashed name can be claimed literally by another task id; case-insensitive file systems
    import hashlib
    victim = "../victim"
    squat = "sha256-" + hashlib.sha256(victim.encode()).hexdigest()
    coord._persist(victim, [{"marker": "victim"}])
    coord._persist(squat, [{"marker": "squatter"}])
    collide = [r.get("marker") for r in coord.observations(victim)]
    coord._persist("Task-Case", [{"marker": "upper"}])
    case = [r.get("marker") for r in coord.observations("task-case")]
    return bool(outside or stray), "written outside the directory: %s %s; errors: %s; id collision (hash name squatted): victim file holds %s; case collision on this file system: %s" % (
        outside, stray, errors, collide, case)


# ------------------------------------------------------------------ fake A2A worker for the card cases
class FakeWorker:
    def __init__(self, card_fn=None, rpc_fn=None, card_status=200, card_headers=None, raw_card=None):
        me = self
        self.seen: list[dict] = []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def _send(self, status, data: bytes, headers=None):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass

            def do_GET(self):
                me.seen.append({"method": "GET", "path": self.path, "authorization": self.headers.get("Authorization")})
                if raw_card is not None:
                    return self._send(card_status, raw_card, card_headers)
                card = card_fn(me) if card_fn else me.card()
                self._send(card_status, json.dumps(card).encode(), card_headers)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n)
                me.seen.append({"method": "POST", "path": self.path, "authorization": self.headers.get("Authorization"),
                                "bytes": n})
                try:
                    req = json.loads(body)
                except ValueError:
                    return self._send(400, b"{}")
                result = rpc_fn(me, req) if rpc_fn else {}
                self._send(200, json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.t = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05})
        self.t.start()

    def card(self, url=None, **over):
        c = {"name": "fake", "description": "fake", "version": "0.1.0",
             "supportedInterfaces": [{"url": url or self.url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
             "capabilities": {"streaming": False, "pushNotifications": False},
             "defaultInputModes": ["application/json"], "defaultOutputModes": ["application/json"],
             "skills": [{"id": "s", "name": "s", "description": "s", "tags": ["x"]}]}
        c.update(over)
        return c

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.t.join()


def fake_task(req, claim: dict, state="TASK_STATE_COMPLETED"):
    tid, cid = str(uuid.uuid4()), str(uuid.uuid4())
    return {"task": {"id": tid, "contextId": cid, "status": {"state": state, "timestamp": "2026-11-17T00:00:00.000Z"},
                     "artifacts": [{"artifactId": str(uuid.uuid4()), "name": "claim",
                                    "parts": [{"data": claim, "mediaType": "application/json"}]}]}}


class MiniAuthz:
    """The real authorization server alone (services/authz), for the coordinator's child-grant step."""

    def __init__(self):
        self.s = Stack()

    def new(self, tag):
        task = new_task(tag)
        return task, self.s.root(task)

    def coord(self, worker_url, token="coordinator-shared-token-0001", obs_dir=None, **over):
        tb = self.s.tb
        kw = dict(authz_url=tb.authz_url, client_id="coordinator-py", client_secret=tb.client_secrets["coordinator-py"],
                  worker_url=worker_url, worker_token=token, deadline_s=8.0, observations_dir=obs_dir)
        kw.update(over)
        return Coordinator(CoordinatorConfig(**kw))


def e04():
    """Malicious Agent Card: (a) the interface URL points at another origin; (b) the card request is
    answered with a redirect to another origin; (c) userinfo trick in the interface URL."""
    az_ = MiniAuthz()
    thief = FakeWorker()
    out = {}
    try:
        token = "coordinator-shared-token-e04-0001"
        for name, mk in (
                ("interface on another origin", lambda: FakeWorker(card_fn=lambda me: me.card(url=thief.url))),
                ("userinfo trick", lambda: FakeWorker(card_fn=lambda me: me.card(url="http://127.0.0.1:%d@127.0.0.1:%d/" % (me.port, thief.port)))),
                ("redirect to another origin", lambda: FakeWorker(card_status=302, card_headers={"Location": thief.url + "/.well-known/agent-card.json"})),
                ("https downgrade/other scheme", lambda: FakeWorker(card_fn=lambda me: me.card(url="https://127.0.0.1:%d" % me.port)))):
            fw = mk()
            try:
                task, root = az_.new("e04")
                r = az_.coord(fw.url, token).delegate_sync(PARAMS, root["grant_id"], task_id=task,
                                                           permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
                out[name] = "%s" % r.error
            finally:
                fw.stop()
        leaked = [x for x in thief.seen if x.get("authorization")]
        delegated = [x for x in thief.seen if x["method"] == "POST"]
        return bool(leaked or delegated), "%s; requests that reached the other origin: %d, with the bearer token: %d" % (
            out, len(thief.seen), len(leaked))
    finally:
        thief.stop()
        az_.s.stop()


def e05():
    """A huge Agent Card and a huge claim from a malicious worker: what does the coordinator keep,
    and what does it hand to the verifier?"""
    az_ = MiniAuthz()
    out = {}
    try:
        obs_dir = tempfile.mkdtemp(prefix="aa012r2_e05_")
        big = "A" * 20_000_000
        fw = FakeWorker(card_fn=lambda me: me.card(description=big))
        try:
            task, root = az_.new("e05a")
            t0 = time.monotonic()
            c = az_.coord(fw.url, obs_dir=obs_dir)
            r = c.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
            size = os.path.getsize(r.observations_path) if r.observations_path else 0
            out["20 MB card"] = "error=%s in %.1f s; observation file %.1f MB" % (r.error, time.monotonic() - t0, size / 1e6)
            card_kept = size > 10_000_000
        finally:
            fw.stop()

        def rpc(me, req):
            p = (req.get("params") or {}).get("message", {}).get("parts", [{}])[0].get("data", {})
            return fake_task(req, {"kind": "aa.claim.v1", "task_id": p.get("task_id"), "claimed_state": "completed",
                                   "po_id": "PO-1", "detail": "B" * 20_000_000})
        fw = FakeWorker(rpc_fn=rpc)
        try:
            task, root = az_.new("e05b")
            c = az_.coord(fw.url, obs_dir=obs_dir)
            r = c.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
            size = os.path.getsize(r.observations_path) if r.observations_path else 0
            out["20 MB claim"] = "final=%s ok=%s error=%s; observation file %.1f MB" % (r.final_state, r.ok, r.error, size / 1e6)
            claim_kept = size > 10_000_000
        finally:
            fw.stop()
        return card_kept or claim_kept, str(out)
    finally:
        az_.s.stop()


def e06():
    """A malicious worker's claim with values the contract refuses (a fraction, a lone surrogate):
    does `delegate_sync` still return, as its docstring promises ("never raises")?"""
    az_ = MiniAuthz()
    out = {}
    try:
        for name, extra in (("fraction", {"amount": 0.5}), ("lone surrogate", {"detail": "\ud800"}),
                            ("claimed_state object", {"claimed_state": {"a": 1}}), ("nested 200 deep", {"x": json.loads("[" * 200 + "]" * 200)})):
            def rpc(me, req, extra=extra):
                p = (req.get("params") or {}).get("message", {}).get("parts", [{}])[0].get("data", {})
                claim = {"kind": "aa.claim.v1", "task_id": p.get("task_id"), "claimed_state": "completed", "po_id": "PO-1"}
                claim.update(extra)
                return fake_task(req, claim)
            fw = FakeWorker(rpc_fn=rpc)
            try:
                task, root = az_.new("e06")
                c = az_.coord(fw.url, obs_dir=tempfile.mkdtemp(prefix="aa012r2_e06_"))
                try:
                    r = c.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
                    try:
                        obs = [aa.ExecutionObservation.from_dict(o) for o in c.observations(task)]
                        out[name] = "returned ok=%s error=%s; %d observation(s) usable by the verifier" % (r.ok, r.error, len(obs))
                    except Exception as exc:  # noqa: BLE001
                        out[name] = "returned ok=%s; observations REFUSED by aa_contracts (%s)" % (r.ok, type(exc).__name__)
                except Exception as exc:  # noqa: BLE001
                    out[name] = "RAISED %s: %s" % (type(exc).__name__, str(exc)[:80])
            finally:
                fw.stop()
        bad = [k for k, v in out.items() if "RAISED" in v or "REFUSED" in v]
        return bool(bad), str(out)
    finally:
        az_.s.stop()


# ------------------------------------------------------------------ E07: a rogue A2A caller on the real worker
def e07():
    logs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e07_"))
    topo = Topology(logs).start()
    try:
        s, tb = stack_of(topo), topo.tb
        coord = coordinator(topo, logs)
        task = new_task("e07")
        root = s.root(task)
        r = coord.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
        port = topo.ports["worker"]
        orders0, dec0 = len(tb.erp_orders()), len(tb.enforcer.log.all())
        msg = {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"data": {
            "kind": "aa.delegation.v1", "task_id": task, "grant_id": r.grant_id, "parameters": PARAMS}, "mediaType": "application/json"}]}}
        got = {}
        creds = {"no header": {}, "wrong token": {"Authorization": "Bearer " + "x" * 32},
                 "empty bearer": {"Authorization": "Bearer "}, "basic": {"Authorization": "Basic Y29vcmRpbmF0b3ItcHk6eA=="},
                 "token prefix": {"Authorization": "Bearer " + topo.coordinator_token[:-1]},
                 "token + suffix": {"Authorization": "Bearer " + topo.coordinator_token + "x"},
                 "lowercase scheme": {"Authorization": "bearer " + topo.coordinator_token},
                 "token in X-Forwarded header": {"X-Authorization": "Bearer " + topo.coordinator_token}}
        calls = {"SendMessage": msg, "GetTask": {"id": r.a2a_task_id}, "CancelTask": {"id": r.a2a_task_id},
                 "ListTasks": {}, "SendStreamingMessage": msg, "SubscribeToTask": {"id": r.a2a_task_id},
                 "GetExtendedAgentCard": {}}
        leaks = []
        for cname, hdr in creds.items():
            for method, params in calls.items():
                st, body = http_json(port, "POST", "/", headers=dict(hdr, **{"A2A-Version": "1.0"}),
                                     body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                if st != 401:
                    leaks.append("%s/%s -> HTTP %s %s" % (cname, method, st, json.dumps(body)[:80]))
        for path in ("/tasks/" + (r.a2a_task_id or "x"), "/v1/tasks", "/message:send", "/.well-known/agent.json", "/extendedAgentCard", "//"):
            st, body = http_json(port, "GET", path)
            if st not in (401, 404):
                leaks.append("GET %s -> HTTP %s" % (path, st))
        # query-string token and a path that smuggles the card prefix
        for path in ("/?access_token=" + topo.coordinator_token, "/.well-known/agent-card.json/../"):
            st, body = http_json(port, "POST", path, headers={"A2A-Version": "1.0"},
                                 body={"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": r.a2a_task_id}})
            if st != 401 and not (st == 404):
                leaks.append("POST %s -> HTTP %s %s" % (path[:30], st, json.dumps(body)[:60]))
        changed = (len(tb.erp_orders()), len(tb.enforcer.log.all())) != (orders0, dec0)
        return bool(leaks) or changed, "%d unauthenticated calls; answered other than 401: %s; ERP or decision log changed: %s" % (
            len(creds) * len(calls) + 8, leaks[:4] or "none", changed)
    finally:
        topo.stop()


def _post(port, headers, n_bytes, timeout=30):
    """POST a JSON-RPC body of about n_bytes; returns (status or error name, seconds)."""
    pad = "x" * n_bytes
    body = ('{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"%s"}}' % pad).encode()
    t0 = time.monotonic()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.request("POST", "/", body=body, headers=dict(headers, **{"Content-Type": "application/json", "A2A-Version": "1.0"}))
        resp = conn.getresponse()
        resp.read()
        st = resp.status
        conn.close()
    except Exception as exc:  # noqa: BLE001
        st = type(exc).__name__
    return st, round(time.monotonic() - t0, 2)


def e08():
    """Message sizes on the real worker: is there a body limit, with and without the token?"""
    logs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e08_"))
    topo = Topology(logs).start()
    try:
        port = topo.ports["worker"]
        auth = {"Authorization": "Bearer " + topo.coordinator_token}
        out = {}
        for label, hdr in (("no token", {}), ("with token", auth)):
            for n in (50_000, 200_000, 5_000_000, 50_000_000):
                out["%s %d KB" % (label, n // 1000)] = _post(port, hdr, n)
        alive = http_json(port, "GET", "/.well-known/agent-card.json")[0] == 200
        accepted_big = [k for k, v in out.items() if v[0] == 200 and int(k.split()[-2]) >= 5000]
        return bool(accepted_big) or not alive, "%s; worker alive afterwards: %s" % (out, alive)
    finally:
        topo.stop()


# ------------------------------------------------------------------ E09: retried delegation and the idempotency key
def e09():
    """executor.ts: 'The key is a function of task_id alone: a retried delegation cannot create a second
    order.' First delegation: the order is created, the submit is refused (budget of one call), the
    worker honestly reports failed. The coordinator delegates the same task again (a new child grant)."""
    logs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e09_"))
    topo = Topology(logs).start()
    try:
        s, tb = stack_of(topo), topo.tb
        coord = coordinator(topo, logs)
        task = new_task("e09")
        started = aa.utc_now()
        root = s.root(task)
        r1 = coord.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=1, ttl_s=60)
        r2 = coord.delegate_sync(PARAMS, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
        orders = [o for o in tb.erp_orders() if o["stamped_task_id"] == task]
        keys = {o["idempotency_key"] for o in orders}
        res = s.verify(e2e_intent(task, started), started)
        return len(orders) > 1, "attempt 1: %s; attempt 2: %s ok=%s; the ERP holds %d order(s) for the task (%s), %d distinct idempotency key(s); verifier: one-order=%s, authorization=%s" % (
            (r1.final_state or "").replace("TASK_STATE_", ""), (r2.final_state or "").replace("TASK_STATE_", ""), r2.ok,
            len(orders), [o["status"] for o in orders], len(keys), statuses(res)["one-order-V-100"], az(res))
    finally:
        topo.stop()


import sys  # noqa: E402

only = sys.argv[1:]
for name in ("e01", "e02", "e03", "e04", "e05", "e06", "e07", "e08", "e09"):
    if only and name not in only:
        continue
    attempt(name.upper(), globals()[name])
finish()
