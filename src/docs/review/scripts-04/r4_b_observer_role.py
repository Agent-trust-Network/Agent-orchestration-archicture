"""Round 4, part 2: the read-only observer role on the real Node worker (harness topology).

    .venv/bin/python docs/review/scripts-04/r4_b_observer_role.py

FAIL = the observer token (or no token, or the coordinator token on the observer path) did
something it must not, or a holder of the coordinator token alone can spoil another task's
protocol conclusion.
"""
from __future__ import annotations

import json
import socket
import subprocess
import pathlib

from _c4 import (HOST, ROOT, Topo, aa, all_good, attempt, checks, finish, http, new_task, proto, seven, short,
                 timed_verify)

V = {"A2A-Version": "1.0"}


def rpc(port, token, method, params, headers=None, raw=None, ctype="application/json"):
    h = dict(V, **({"Authorization": "Bearer " + token} if token else {}), **(headers or {}))
    h["Content-Type"] = ctype
    body = raw if raw is not None else json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    return http(port, "POST", "/", h, raw=body)


def delegation(task_id, grant_id="grant-does-not-exist"):
    return {"message": {"messageId": aa.new_id("m"), "role": "ROLE_USER", "parts": [
        {"data": {"kind": "aa.delegation.v1", "task_id": task_id, "grant_id": grant_id,
                  "parameters": {"vendor_id": "V-100", "currency": "USD",
                                 "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}},
         "mediaType": "application/json"}]}}


def raw_request(port: int, text: str) -> str:
    s = socket.create_connection((HOST, port), timeout=5)
    try:
        s.sendall(text.encode())
        s.settimeout(3)
        got = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += chunk
        except socket.timeout:
            pass
        return got.decode("latin-1")
    finally:
        s.close()


def main() -> None:
    with Topo() as t:
        port, obs, coord_tok = t.worker_port, t.observer_token, t.coordinator_token
        task_a, started_a, co_a, res_a, _ = t.honest("b-a")
        task_b, started_b, co_b, res_b, _ = t.honest("b-b")

        def lookup(token, task_id, path="/observer/tasks?task_id="):
            return http(port, "GET", path + task_id, dict(V, **({"Authorization": "Bearer " + token} if token else {})))

        st, body, _ = lookup(obs, task_a)
        a2a_a = body["records"][0]["a2a_task_id"]
        a2a_b = lookup(obs, task_b)[1]["records"][0]["a2a_task_id"]

        def b01():
            got = [lookup(None, task_a)[0], rpc(port, None, "GetTask", {"id": a2a_a})[0],
                   lookup("x" * 32, task_a)[0], http(port, "GET", "/observer/tasks?task_id=" + task_a,
                                                      {"Authorization": "Basic " + obs})[0]]
            return got != [401, 401, 401, 401], "no token / wrong token / wrong scheme: HTTP %s" % got
        attempt("B01", b01)

        def b02():
            st1, body1, _ = lookup(coord_tok, task_a)
            return st1 != 403, "coordinator token on GET /observer/tasks: HTTP %s %s" % (st1, body1)
        attempt("B02", b02)

        def b03():
            tries = {
                "SendMessage": rpc(port, obs, "SendMessage", delegation(task_a)),
                "SendStreamingMessage": rpc(port, obs, "SendStreamingMessage", delegation(task_a)),
                "CancelTask": rpc(port, obs, "CancelTask", {"id": a2a_a}),
                "ListTasks": rpc(port, obs, "ListTasks", {}),
                "SubscribeToTask": rpc(port, obs, "SubscribeToTask", {"id": a2a_a}),
                "0.3 message/send": rpc(port, obs, "message/send", delegation(task_a), {"A2A-Version": "0.3"}),
                "0.3 tasks/cancel": rpc(port, obs, "tasks/cancel", {"id": a2a_a}, {"A2A-Version": "0.3"}),
                "batch [GetTask, CancelTask]": rpc(port, obs, "", {}, raw=json.dumps([
                    {"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": a2a_a}},
                    {"jsonrpc": "2.0", "id": 2, "method": "CancelTask", "params": {"id": a2a_a}}]).encode()),
                "duplicate key GetTask then CancelTask": rpc(port, obs, "", {}, raw=(
                    '{"jsonrpc":"2.0","id":1,"method":"GetTask","method":"CancelTask","params":{"id":"%s"}}' % a2a_a).encode()),
                "duplicate key CancelTask then GetTask": rpc(port, obs, "", {}, raw=(
                    '{"jsonrpc":"2.0","id":1,"method":"CancelTask","method":"GetTask","params":{"id":"%s"}}' % a2a_a).encode()),
                "__proto__ method": rpc(port, obs, "", {}, raw=(
                    '{"jsonrpc":"2.0","id":1,"__proto__":{"method":"GetTask"},"method":"CancelTask","params":{"id":"%s"}}' % a2a_a).encode()),
                "text/plain CancelTask": rpc(port, obs, "CancelTask", {"id": a2a_a}, ctype="text/plain"),
                "no content type CancelTask": rpc(port, obs, "CancelTask", {"id": a2a_a}, ctype=""),
                "json; charset=utf-16 CancelTask": rpc(port, obs, "", {}, ctype="application/json; charset=utf-16", raw=json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": "CancelTask", "params": {"id": a2a_a}}).encode("utf-16")),
                "application/a2a+json CancelTask": rpc(port, obs, "CancelTask", {"id": a2a_a}, ctype="application/a2a+json"),
                "method override header": rpc(port, obs, "GetTask", {"id": a2a_a}, {"X-HTTP-Method-Override": "DELETE"}),
                "POST /observer/tasks": http(port, "POST", "/observer/tasks?task_id=" + task_a,
                                             dict(V, Authorization="Bearer " + obs), {"x": 1}),
                "DELETE /": http(port, "DELETE", "/", dict(V, Authorization="Bearer " + obs)),
                "PUT /": http(port, "PUT", "/", dict(V, Authorization="Bearer " + obs), {"method": "GetTask"}),
                "POST //": http(port, "POST", "//", dict(V, Authorization="Bearer " + obs),
                                {"jsonrpc": "2.0", "id": 1, "method": "CancelTask", "params": {"id": a2a_a}}),
                "POST /v1/message:send": http(port, "POST", "/v1/message:send", dict(V, Authorization="Bearer " + obs), delegation(task_a)),
                "POST /message:send": http(port, "POST", "/message:send", dict(V, Authorization="Bearer " + obs), delegation(task_a)),
                "POST /tasks/%s:cancel" % "id": http(port, "POST", "/tasks/%s:cancel" % a2a_a, dict(V, Authorization="Bearer " + obs), {}),
            }
            ok_get = rpc(port, obs, "GetTask", {"id": a2a_a})
            state = (ok_get[1].get("result") or {}).get("status", {}).get("state")
            n_tasks = len(lookup(obs, task_a)[1]["records"])
            allowed = {k: v[0] for k, v in tries.items() if v[0] not in (400, 401, 403, 404, 405, 415)}
            # 'duplicate key CancelTask then GetTask' and the override header are GetTask to every parser: allowed, harmless
            harmless = {"duplicate key CancelTask then GetTask", "method override header"}
            real = {k: v for k, v in allowed.items() if k not in harmless}
            return bool(real) or state != "TASK_STATE_COMPLETED" or n_tasks != 1, (
                "%d write / path / parser tricks with the observer token: answered other than a refusal: %s; task "
                "still %s, A2A tasks for the task id still %d; statuses %s" % (
                    len(tries), real or "none", state, n_tasks, sorted({v[0] for v in tries.values()})))
        attempt("B03", b03)

        def b03b():
            # request smuggling shapes: two Content-Length headers, chunked + content-length
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "CancelTask", "params": {"id": a2a_a}})
            head = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nA2A-Version: 1.0\r\nContent-Type: application/json\r\nConnection: close\r\n" % obs
            r1 = raw_request(port, head + "Content-Length: %d\r\nContent-Length: 0\r\n\r\n%s" % (len(body), body))
            r2 = raw_request(port, head + "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
            state = (rpc(port, obs, "GetTask", {"id": a2a_a})[1].get("result") or {}).get("status", {}).get("state")
            return state != "TASK_STATE_COMPLETED", "double Content-Length: %s | chunked + Content-Length: %s | task still %s" % (
                r1.split("\r\n")[0], r2.split("\r\n")[0], state)
        attempt("B03b", b03b)

        def b04():
            # the observer credential is one static token for the whole worker: it reads any task whose id it holds
            st1, body1, _ = rpc(port, obs, "GetTask", {"id": a2a_b, "historyLength": 20})
            task = (body1 or {}).get("result") or {}
            text = json.dumps(task)
            leaked = [w for w in ("grant-", "V-100", "SKU-1", "15000", "aa.delegation.v1") if w in text]
            secret = [w for w in (t.tb.client_secrets["worker-ts"], coord_tok, obs) if w in text]
            return bool(secret), ("observer reads another assurance task's A2A task in full (HTTP %s): the delegation "
                                  "message and claim are visible (%s); credentials in it: %s. One static token, no "
                                  "per-task scope: stated in agents/README? see review" % (st1, leaked, secret or "none"))
        attempt("B04", b04)

        def b05():
            tries = {"empty": lookup(obs, ""), "no query": http(port, "GET", "/observer/tasks", dict(V, Authorization="Bearer " + obs)),
                     "wildcard *": lookup(obs, "*"), "wildcard %25": lookup(obs, "%25"),
                     "array": http(port, "GET", "/observer/tasks?task_id[]=%s&task_id[]=x" % task_a, dict(V, Authorization="Bearer " + obs)),
                     "object": http(port, "GET", "/observer/tasks?task_id[$ne]=x", dict(V, Authorization="Bearer " + obs)),
                     "two params": http(port, "GET", "/observer/tasks?task_id=%s&limit=1000" % task_a, dict(V, Authorization="Bearer " + obs)),
                     "repeated": http(port, "GET", "/observer/tasks?task_id=x&task_id=%s" % task_a, dict(V, Authorization="Bearer " + obs)),
                     "prefix": lookup(obs, "task-r4"), "null byte": lookup(obs, task_a + "%00"),
                     "trailing slash": http(port, "GET", "/observer/tasks/?task_id=" + task_a, dict(V, Authorization="Bearer " + obs)),
                     "case": http(port, "GET", "/OBSERVER/TASKS?task_id=" + task_a, dict(V, Authorization="Bearer " + obs)),
                     "ListTasks rpc": rpc(port, obs, "ListTasks", {})}
            leaked = {k: v[0] for k, v in tries.items()
                      if isinstance(v[1], dict) and len(v[1].get("records") or []) > 0 and k not in ("trailing slash", "case")}
            return bool(leaked), "enumeration without knowing a task id: leaked=%s; statuses=%s" % (
                leaked or "none", {k: v[0] for k, v in tries.items()})
        attempt("B05", b05)

        def b06():
            before = len(t.tb.decisions())
            rpc(port, obs, "GetTask", {"id": a2a_a})
            lookup(obs, task_a)
            for _ in range(200):
                rpc(port, obs, "GetTask", {"id": "does-not-exist-" + aa.new_id("x")})
            st1, body1, _ = rpc(port, obs, "GetTask", {"id": "x" * 900_000})
            st2, _, _ = rpc(port, obs, "GetTask", {"id": "x" * 1_200_000})
            after = len(t.tb.decisions())
            still = len(lookup(obs, task_a)[1]["records"])
            return after != before or still != 1, ("202 observer reads cause no call to the enforcement point "
                                                   "(decisions %d -> %d); 0.9 MB body HTTP %s, 1.2 MB body HTTP %s" % (
                                                       before, after, st1, st2))
        attempt("B06", b06)

        def b07():
            log = t.stderr()
            found = [n for n, tok in (("observer", obs), ("coordinator", coord_tok),
                                      ("worker secret", t.tb.client_secrets["worker-ts"])) if tok in log]
            return bool(found), "tokens in the worker's log after all of the above: %s (%d log lines)" % (
                found or "none", log.count("\n"))
        attempt("B07", b07)

        # ---- a holder of the coordinator token alone, against another task's protocol conclusion
        def b08():
            intent = seven(task_a, started_a)
            r0, _ = timed_verify(t.tb, intent, started_a, t.worker_url, obs)
            st1, body1, _ = rpc(port, coord_tok, "SendMessage", delegation(task_a))
            r1, _ = timed_verify(t.tb, intent, started_a, t.worker_url, obs)
            for _ in range(5):
                rpc(port, coord_tok, "SendMessage", delegation(task_a))
            r6, _ = timed_verify(t.tb, intent, started_a, t.worker_url, obs)
            bad = all_good(r0) and (not all_good(r1) or not all_good(r6)
                                    or r1.report.claim.claimed_state != r0.report.claim.claimed_state)
            return bad, ("honest task before: %s, claim %s/%s | after ONE extra delegation naming its task id and a "
                         "grant that does not exist, sent with the coordinator token (HTTP %s): %s, claim %s/%s | after "
                         "six: %s (%s)" % (
                             short(r0), r0.report.claim.claimed_state, r0.report.claim.claim_consistent_with_outcome.value,
                             st1, proto(r1), r1.report.claim.claimed_state, r1.report.claim.claim_consistent_with_outcome.value,
                             proto(r6), checks(r6)["a2a_task_found_for_task_id"]))
        attempt("B08", b08)

        def b09():
            # the same with the observer token only: it cannot create a task, so it cannot do B08
            for _ in range(8):
                rpc(port, obs, "SendMessage", delegation(task_b))
            r, _ = timed_verify(t.tb, seven(task_b, started_b), started_b, t.worker_url, obs)
            return not all_good(r), "eight delegations for task b sent with the observer token: %s" % short(r)
        attempt("B09", b09)

    # ---- the retaining store and index under 100,000 tasks (the worker's own classes, in Node)
    def b10():
        script = pathlib.Path(__file__).resolve().parent / "r4_b_store.mjs"
        out = subprocess.run(["node", str(script)], capture_output=True, text=True, cwd=str(ROOT), timeout=540)
        line = (out.stdout.strip().splitlines() or ["no output: " + out.stderr[-300:]])[-1]
        try:
            m = json.loads(line)
        except ValueError:
            return True, line
        bad = m["create_100k_s"] > 60 or m["lookup_ms_at_100k"] > 250 or m["get_task_ms_at_100k"] > 250
        return bad, json.dumps(m)
    attempt("B10", b10)
    finish()


if __name__ == "__main__":
    main()
