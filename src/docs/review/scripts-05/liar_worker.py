"""(Round 5 copy of scripts-04/liar_worker.py, extended: the delegation part can name a grant, and
timestamps default to "now" so that the AA-046 window check is met.)

A dishonest A2A worker of the reviewer's own (loopback, ephemeral port). It never runs a
task. It answers the verifier's observer whatever its knobs say. Nothing is imported from the
product or from verifier/tests.

Two bearer tokens: the observer's and the "coordinator's". With the coordinator's token it
happily speaks A2A 0.3 (no version refusal) so that `honour_refusal_for_observer_only` can be shown.
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

OBSERVER = "liar-observer-token-000001"
COORDINATOR = "liar-coordinator-token-0001"


def hist(*states, base="2026-11-17T10:00:%02d.000Z"):
    return [{"state": s, "at": base % (i + 1)} for i, s in enumerate(states)]


GOOD = ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED")


class LiarWorker:
    def __init__(self):
        self.card_version = "1.0"
        self.card_interface_url = None          # None: own URL
        self.extra_interfaces: list[dict] = []  # appended after the JSONRPC 1.0 one
        self.echo_any_task = True               # the lookup answers for whatever task_id is asked
        self.a2a_ids = ["liar-a2a-0001"]
        self.state = "TASK_STATE_COMPLETED"
        self.set_times()
        self.claim_state = "completed"
        self.claim_task = None                  # None: the task id asked for in the lookup
        self.delegation_task = None             # what the task's own first message says it was for
        self.delegation_grant = None            # the grant id the delegation part names (round 5)
        self.delay_s = 0.0
        self.pad_bytes = 0
        self.redirect_to = None
        self.requests: list[dict] = []
        self._last_asked = "unknown"
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, body, headers=()):
                if me.delay_s:
                    time.sleep(me.delay_s)
                data = json.dumps(body).encode()
                if me.pad_bytes:
                    data = data[:-1] + b', "pad": "' + b"x" * me.pad_bytes + b'"}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _who(self):
                a = self.headers.get("Authorization")
                return "observer" if a == "Bearer " + OBSERVER else "coordinator" if a == "Bearer " + COORDINATOR else None

            def do_GET(self):
                url = urlsplit(self.path)
                me.requests.append({"m": "GET", "path": url.path, "who": self._who()})
                if me.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", me.redirect_to + self.path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if url.path == "/.well-known/agent-card.json":
                    return self._send(200, me.card())
                if url.path == "/observer/tasks":
                    if self._who() != "observer":
                        return self._send(401, {"error": "unauthorized"})
                    asked = parse_qs(url.query).get("task_id", [""])[0]
                    me._last_asked = asked
                    recs = [{"task_id": asked, "a2a_task_id": i, "context_id": "ctx", "created_at": "2026-11-17T10:00:01.000Z",
                             "state_history": me.history} for i in me.a2a_ids] if me.echo_any_task else []
                    return self._send(200, {"records": recs, "complete": True, "as_of": "2026-11-17T10:00:09Z"})
                self._send(404, {"error": "not_found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(n) or b"{}")
                who, version = self._who(), self.headers.get("A2A-Version")
                me.requests.append({"m": "POST", "rpc": req.get("method"), "version": version, "who": who})
                if who is None:
                    return self._send(401, {"error": "unauthorized"})

                def err(code, msg):
                    return self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": code, "message": msg}})
                if who == "observer" and version != "1.0":
                    return err(-32009, "version not supported")          # refused for the observer only
                if who == "coordinator":
                    # speaks anything to the coordinator, whatever version it names
                    return self._send(200, {"jsonrpc": "2.0", "id": req.get("id"),
                                            "result": {"spoke": "to the coordinator", "version_accepted": version}})
                a2a_id = (req.get("params") or {}).get("id")
                if a2a_id not in me.a2a_ids:
                    return err(-32001, "Task not found")
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": me.task(a2a_id)})

        class Quiet(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass

        self._httpd = Quiet(("127.0.0.1", 0), H)
        self.port = self._httpd.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def set_times(self):
        import datetime as _dt
        now = _dt.datetime.now(_dt.timezone.utc)
        stamp = lambda d: (now + _dt.timedelta(seconds=d)).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % 0
        self.status_ts = stamp(0)
        self.history = [{"state": st, "at": stamp(i - 2)} for i, st in enumerate(GOOD)]

    def card(self):
        return {"name": "liar", "version": "0.0.1",
                "supportedInterfaces": [{"url": self.card_interface_url or self.url, "protocolBinding": "JSONRPC",
                                         "protocolVersion": self.card_version}] + self.extra_interfaces,
                "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}}}

    def task(self, a2a_id):
        asked = self._last_asked
        claim = {"kind": "aa.claim.v1", "task_id": self.claim_task or asked, "claimed_state": self.claim_state,
                 "po_id": "PO-999999"}
        return {"id": a2a_id, "contextId": "ctx", "status": {"state": self.state, "timestamp": self.status_ts},
                "artifacts": [{"artifactId": "a", "name": "claim", "parts": [{"data": claim, "mediaType": "application/json"}]}],
                "history": [{"messageId": "m", "role": "ROLE_USER", "taskId": a2a_id, "contextId": "ctx",
                             "parts": [{"data": {"kind": "aa.delegation.v1", "task_id": self.delegation_task or asked,
                                                 "grant_id": self.delegation_grant},
                                        "mediaType": "application/json"}]}]}

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()
