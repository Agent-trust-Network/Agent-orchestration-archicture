"""A fake A2A worker (loopback, ephemeral port) for A2AObserver tests. Written from what was
captured on the wire of the real worker (@a2a-js/sdk 1.3.0, JSON-RPC binding, A2A 1.0); it
imports nothing from agents/.

    GET  /.well-known/agent-card.json                    public
    GET  /observer/tasks?task_id=<assurance task id>     observer bearer; {records, complete, as_of}
    POST /   JSON-RPC GetTask                            observer bearer, A2A-Version: 1.0

Every knob is an attribute, so a test can make the worker lie in exactly one way."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

OBSERVER_TOKEN = "observer-token-for-tests-0001"
A2A_ID = "a2a-task-0001"
CONTEXT_ID = "ctx-0001"
GRANT_ID = "grant-0001"                                 # the grant the delegation message names (helpers.GRANT)
AS_OF = "2026-11-16T10:00:09Z"


def ts(sec: int) -> str:
    return f"2026-11-16T10:00:{sec:02d}.000Z"


def claim(task_id: str, state: str = "completed", **extra) -> dict:
    return dict({"kind": "aa.claim.v1", "task_id": task_id, "claimed_state": state, "po_id": "PO-000001"}, **extra)


def task(task_id: str, *, state: str = "TASK_STATE_COMPLETED", a2a_id: str = A2A_ID, claims=None, at: str = ts(4)) -> dict:
    """An A2A 1.0 Task as the JS SDK serialises it."""
    parts = [claim(task_id)] if claims is None else claims
    return {"id": a2a_id, "contextId": CONTEXT_ID, "status": {"state": state, "timestamp": at},
            "artifacts": [{"artifactId": f"art-{i}", "name": "claim", "parts": [{"data": c, "mediaType": "application/json"}]}
                          for i, c in enumerate(parts)],
            "history": [{"messageId": "m-1", "role": "ROLE_USER", "taskId": a2a_id, "contextId": CONTEXT_ID,
                         "parts": [{"data": {"kind": "aa.delegation.v1", "task_id": task_id, "grant_id": GRANT_ID,
                                             "parameters": {"vendor_id": "V-100"}},
                                    "mediaType": "application/json"}]}]}


def history(*states: str) -> list[dict]:
    return [{"state": s, "at": ts(1 + i)} for i, s in enumerate(states)]


class FakeWorker:
    def __init__(self, task_id: str, *, token: str = OBSERVER_TOKEN):
        self.token = token
        self.task_id = task_id
        self.protocol_version = "1.0"                   # declared in the card
        self.interface_url: str | None = None           # None: this worker's own URL
        self.security = {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer", "bearerFormat": "opaque"}}}
        self.card_status = 200
        self.refuse_versions = True                     # False: answers a 0.3 request as if it were 1.0
        self.tasks: dict[str, dict] = {A2A_ID: task(task_id)}
        #: lookup records; `state_history` None means the worker serves none
        self.index: list[dict] = [{"task_id": task_id, "a2a_task_id": A2A_ID, "context_id": CONTEXT_ID,
                                   "created_at": ts(1),
                                   "state_history": history("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING",
                                                            "TASK_STATE_COMPLETED")}]
        self.lookup_complete = True
        self.lookup_raw: bytes | None = None            # send these bytes instead of the lookup answer
        self.rpc_raw: bytes | None = None
        self.content_type = "application/json"
        self.requests: list[dict] = []
        worker = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status: int, body, headers=()):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", worker.content_type)
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _authorised(self) -> bool:
                return self.headers.get("Authorization") == "Bearer " + worker.token

            def do_GET(self):
                url = urlsplit(self.path)
                worker.requests.append({"method": "GET", "path": url.path, "version": self.headers.get("A2A-Version"),
                                        "authorization": self.headers.get("Authorization")})
                if url.path == "/.well-known/agent-card.json":
                    if worker.card_status != 200:
                        return self._send(worker.card_status, {"error": "no card"})
                    return self._send(200, worker.card())
                if url.path == "/observer/tasks":
                    if not self._authorised():
                        return self._send(401, {"error": "unauthorized"})
                    if worker.lookup_raw is not None:
                        return self._send(200, worker.lookup_raw)
                    wanted = parse_qs(url.query).get("task_id", [None])[0]
                    return self._send(200, {"records": [r for r in worker.index if r["task_id"] == wanted],
                                            "complete": worker.lookup_complete, "as_of": AS_OF})
                self._send(404, {"error": "not_found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(n) or b"{}")
                version = self.headers.get("A2A-Version")
                worker.requests.append({"method": "POST", "rpc": req.get("method"), "version": version,
                                        "params": req.get("params"), "authorization": self.headers.get("Authorization")})
                if not self._authorised():
                    return self._send(401, {"error": "unauthorized"})
                if worker.rpc_raw is not None:
                    return self._send(200, worker.rpc_raw)

                def error(code, message):
                    return self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": code, "message": message}})
                if version != "1.0" and worker.refuse_versions:
                    return error(-32009, "version not supported")
                if req.get("method") != "GetTask":
                    return self._send(403, {"error": "forbidden_for_observer"})
                found = worker.tasks.get((req.get("params") or {}).get("id"))
                if found is None:
                    return error(-32001, "Task not found")
                self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": found})

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):      # a client that hung up early is not news
                pass

        self._httpd = Quiet(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def card(self) -> dict:
        return {"name": "fake worker", "version": "0.0.1",
                "supportedInterfaces": [{"url": self.interface_url or self.url, "protocolBinding": "JSONRPC",
                                         "protocolVersion": self.protocol_version}],
                "securitySchemes": self.security, "securityRequirements": [{"schemes": {"bearer": {}}}]}

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join()

    def __enter__(self) -> "FakeWorker":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
