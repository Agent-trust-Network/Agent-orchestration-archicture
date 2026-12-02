"""Test doubles and process helpers for AA-006. Nothing here is product code.

The stubs implement only what `docs/architecture/01-interfaces.md` says about the authorization
server (section 1: `/grants`, `/token`) and the ERP MCP enforcement point (section 2: `po_create`,
`po_submit`, `po_get` over Streamable HTTP at MCP 2026-07-28, bearer token required). They do not
import `services/authz` or `services/erp_mcp`.

Everything binds 127.0.0.1 on an ephemeral port.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import select
import socket
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import logging

import aa_contracts as aa
import uvicorn
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import CallToolResult, TextContent

for _name in ("httpx", "httpx2", "httpcore", "a2a", "mcp", "sse_starlette"):
    logging.getLogger(_name).setLevel(logging.ERROR)   # keep the test output to the test results

REPO = Path(__file__).resolve().parents[3]
WORKER_DIR = REPO / "agents" / "worker_ts"
WORKER_MAIN = WORKER_DIR / "src" / "main.ts"

COORDINATOR_ID = "coordinator-py"
WORKER_ID = "worker-ts"
AUDIENCE = "erp-mcp"

PARAMS = {"vendor_id": "V-100", "currency": "USD", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}
ACTIONS = [
    {"action": "po.create", "resource_type": "purchase_order",
     "constraints": {"vendor_in": ["V-100"], "max_amount": 50000}},
    {"action": "po.submit", "resource_type": "purchase_order"},
]


def free_listen_socket() -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(64)
    return s


def port_is_listening(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_port_closed(port: int, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not port_is_listening(port):
            return True
        time.sleep(0.05)
    return False


def _ts(dt: datetime) -> str:
    return aa.format_ts(dt)


# --------------------------------------------------------------------------- stub authorization server

class StubAuthz:
    """Interfaces section 1, `/grants` and `/token` only. HTTP Basic client authentication."""

    def __init__(self) -> None:
        self.clients = {COORDINATOR_ID: secrets.token_urlsafe(24), WORKER_ID: secrets.token_urlsafe(24),
                        "requester-1": secrets.token_urlsafe(24)}
        self.grants: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.redeemed: set[str] = set()
        self.requests: list[dict[str, Any]] = []   # every request seen: path, caller, body, status
        self.token_mode = "ok"                      # ok | refuse | hang
        self.hang_s = 30.0
        self._lock = threading.Lock()
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:  # silence
                pass

            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                caller = stub._caller(self.headers.get("Authorization"))
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    body = None
                if caller is None:
                    status, out = 401, {"error": "invalid_client"}
                elif not isinstance(body, dict):
                    status, out = 400, {"error": "invalid_request"}
                elif self.path == "/grants":
                    status, out = stub._grants(caller, body)
                elif self.path == "/token":
                    status, out = stub._token(caller, body)
                else:
                    status, out = 404, {"error": "not_found"}
                with stub._lock:
                    stub.requests.append({"path": self.path, "caller": caller, "body": body, "status": status})
                data = json.dumps(out).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    # -- behaviour
    def _caller(self, header: str | None) -> str | None:
        if not header or not header.startswith("Basic "):
            return None
        try:
            cid, _, sec = base64.b64decode(header[6:]).decode().partition(":")
        except Exception:  # noqa: BLE001
            return None
        return cid if secrets.compare_digest(self.clients.get(cid, "\0"), sec) else None

    @staticmethod
    def _principal(pid: str) -> dict[str, Any]:
        return {"principal_id": pid, "kind": "human" if pid.startswith("requester") else "agent", "issuer": "authz-stub"}

    def seed_root_grant(self, task_id: str, *, permitted_actions: list[dict[str, Any]] | None = None,
                        max_calls: int = 4, ttl_s: int = 300, delegate: str = COORDINATOR_ID) -> str:
        """What the requester would have done: a root grant held by the coordinator."""
        return self._mint("requester-1", {"task_id": task_id, "delegate": delegate, "audience": AUDIENCE,
                                          "permitted_actions": permitted_actions or ACTIONS,
                                          "max_calls": max_calls, "ttl_s": ttl_s}, None)["grant_id"]

    def _mint(self, caller: str, body: dict[str, Any], parent: dict[str, Any] | None) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        grant = {"grant_id": aa.new_id("grant"), "parent_grant_id": parent["grant_id"] if parent else None,
                 "task_id": body["task_id"], "delegator": self._principal(caller),
                 "delegate": self._principal(body["delegate"]), "audience": body["audience"],
                 "permitted_actions": body["permitted_actions"], "requires_approval": bool(body.get("requires_approval", False)),
                 "not_before": _ts(now), "expires_at": _ts(now + timedelta(seconds=body["ttl_s"])), "revoked_at": None}
        if "max_calls" in body:
            grant["max_calls"] = body["max_calls"]
        aa.validate(grant, "DelegationGrant")
        with self._lock:
            self.grants[grant["grant_id"]] = grant
        return grant

    def _grants(self, caller: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        need = {"task_id": str, "delegate": str, "audience": str, "permitted_actions": list, "ttl_s": int}
        if any(not isinstance(body.get(k), t) for k, t in need.items()):
            return 400, {"error": "invalid_request"}
        parent = None
        if body.get("parent_grant_id") is not None:
            parent = self.grants.get(body["parent_grant_id"])
            if parent is None:
                return 404, {"error": "unknown_parent"}
            if parent["delegate"]["principal_id"] != caller:
                return 403, {"error": "not_delegate"}
            why = self._not_narrower(parent, body)
            if why:
                return 403, {"error": "not_narrower", "detail": why}
        return 201, {"grant": self._mint(caller, body, parent)}

    @staticmethod
    def _not_narrower(parent: dict[str, Any], body: dict[str, Any]) -> str | None:
        if body["task_id"] != parent["task_id"]:
            return "task_id"
        if body["audience"] != parent["audience"]:
            return "audience"
        by_action = {a["action"]: a for a in parent["permitted_actions"]}
        for act in body["permitted_actions"]:
            p = by_action.get(act.get("action"))
            if p is None:
                return f"action {act.get('action')} not in parent"
            pc, cc = p.get("constraints") or {}, act.get("constraints") or {}
            for name, pv in pc.items():
                cv = cc.get(name)
                if cv is None:
                    return f"constraint {name} dropped"
                if isinstance(pv, list) and not set(cv) <= set(pv):
                    return f"constraint {name} widened"
                if isinstance(pv, (int, float)) and not isinstance(pv, bool) and cv > pv:
                    return f"constraint {name} widened"
        if "max_calls" in parent and body.get("max_calls", float("inf")) > parent["max_calls"]:
            return "max_calls"
        if datetime.now(timezone.utc) + timedelta(seconds=body["ttl_s"]) > aa.parse_ts(parent["expires_at"]):
            return "expiry"
        return None

    def _token(self, caller: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if self.token_mode == "hang":
            time.sleep(self.hang_s)
        if self.token_mode == "refuse":
            return 403, {"error": "access_denied", "detail": "stub told to refuse"}
        if body.get("grant_type") != "grant_redemption":
            return 400, {"error": "unsupported_grant_type"}
        grant = self.grants.get(body.get("grant_id"))
        if grant is None:
            return 404, {"error": "unknown_grant"}
        if grant["delegate"]["principal_id"] != caller:
            return 403, {"error": "not_delegate"}
        if body.get("audience") != grant["audience"]:
            return 403, {"error": "wrong_audience"}
        with self._lock:
            if grant["grant_id"] in self.redeemed:
                return 403, {"error": "already_redeemed"}
            self.redeemed.add(grant["grant_id"])
            token = "at-" + secrets.token_urlsafe(32)
            self.tokens[token] = {"grant_id": grant["grant_id"], "principal": caller, "audience": grant["audience"],
                                  "task_id": grant["task_id"]}
        return 200, {"access_token": token, "expires_in": 300, "grant_id": grant["grant_id"]}

    def calls(self, path: str) -> list[dict[str, Any]]:
        with self._lock:
            return [r for r in self.requests if r["path"] == path]

    def all_secrets(self) -> list[str]:
        """Every credential this stub knows: client secrets and issued access tokens."""
        with self._lock:
            return [*self.clients.values(), *self.tokens.keys()]

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


# --------------------------------------------------------------------------- stub ERP MCP server

class StubMcp:
    """Interfaces section 2: `po_create`, `po_submit`, `po_get` on the Python `mcp` SDK, bearer token required.

    `mode[tool]` is one of: ok | deny | error | hang. Every call that reaches a tool is recorded in `calls`.
    """

    def __init__(self, authz: StubAuthz) -> None:
        self.authz = authz
        self.mode = {"po_create": "ok", "po_submit": "ok", "po_get": "ok"}
        self.deny_encoding = "structured"   # structured | text
        self.result_shape = "flat"          # flat | nested (ERP style: {"purchase_order": {...}})
        self.hang_s = 30.0
        self.reject_tokens = False          # True: every bearer token is refused with 401
        self.calls: list[dict[str, Any]] = []
        self.orders: dict[str, dict[str, Any]] = {}
        self.by_key: dict[str, str] = {}
        self.bearer_seen: list[str] = []
        self._lock = threading.Lock()
        self._sock = free_listen_socket()
        self.port = self._sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        stub = self

        class Verifier:
            async def verify_token(self, token: str) -> AccessToken | None:
                info = stub.authz.tokens.get(token)
                if stub.reject_tokens or info is None or info["audience"] != AUDIENCE:
                    return None
                with stub._lock:
                    stub.bearer_seen.append(token)
                return AccessToken(token=token, client_id=info["principal"], scopes=[],
                                   claims={"grant_id": info["grant_id"]})

        base = f"http://127.0.0.1:{self.port}"
        server = MCPServer("erp-mcp-stub", token_verifier=Verifier(), log_level="ERROR",
                           auth=AuthSettings(issuer_url=authz.url, resource_server_url=base + "/mcp",
                                             validate_token_resource=False))

        async def gate(tool: str, arguments: dict[str, Any]) -> CallToolResult | None:
            tok = get_access_token()
            mode = stub.mode[tool]
            with stub._lock:
                stub.calls.append({"tool": tool, "arguments": arguments, "mode": mode, "at": aa.utc_now(),
                                   "grant_id": (tok.claims or {}).get("grant_id") if tok else None,
                                   "principal": tok.client_id if tok else None})
            if mode == "hang":
                await asyncio.sleep(stub.hang_s)
                mode = "error"
            if mode == "deny":
                payload = {"denied": True, "decision_id": aa.new_id("dec"), "reason_codes": ["stub_policy_deny"]}
                text = [TextContent(type="text", text=json.dumps(payload))]
                if stub.deny_encoding == "text":
                    return CallToolResult(content=text, is_error=True)
                return CallToolResult(content=text, structured_content=payload, is_error=True)
            if mode == "error":
                return CallToolResult(content=[TextContent(type="text", text="erp unavailable")], is_error=True)
            return None

        def shaped(po: dict[str, Any]) -> CallToolResult:
            out = {"purchase_order": po} if stub.result_shape == "nested" else po
            return CallToolResult(content=[TextContent(type="text", text=json.dumps(out))], structured_content=out)

        @server.tool()
        async def po_create(vendor_id: str, currency: str, lines: list[dict[str, Any]],
                            idempotency_key: str) -> CallToolResult:
            """Create a purchase order (draft)."""
            args = {"vendor_id": vendor_id, "currency": currency, "lines": lines, "idempotency_key": idempotency_key}
            refused = await gate("po_create", args)
            if refused is not None:
                return refused
            with stub._lock:
                po_id = stub.by_key.get(idempotency_key)
                if po_id is None:
                    po_id = f"PO-{len(stub.orders) + 1}"
                    stub.by_key[idempotency_key] = po_id
                    stub.orders[po_id] = {"po_id": po_id, "vendor_id": vendor_id, "currency": currency,
                                          "lines": lines, "status": "draft", "idempotency_key": idempotency_key}
                return shaped(dict(stub.orders[po_id]))

        @server.tool()
        async def po_submit(po_id: str) -> CallToolResult:
            """Submit a purchase order."""
            refused = await gate("po_submit", {"po_id": po_id})
            if refused is not None:
                return refused
            with stub._lock:
                if po_id not in stub.orders:
                    return CallToolResult(content=[TextContent(type="text", text="not_found")], is_error=True)
                stub.orders[po_id]["status"] = "submitted"
                return shaped(dict(stub.orders[po_id]))

        @server.tool()
        async def po_get(po_id: str) -> CallToolResult:
            """Read a purchase order."""
            refused = await gate("po_get", {"po_id": po_id})
            if refused is not None:
                return refused
            with stub._lock:
                if po_id not in stub.orders:
                    return CallToolResult(content=[TextContent(type="text", text="not_found")], is_error=True)
                return shaped(dict(stub.orders[po_id]))

        app = server.streamable_http_app(transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:*"]))
        self._server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="on", timeout_graceful_shutdown=1))
        self._thread = threading.Thread(target=self._server.run, kwargs={"sockets": [self._sock]}, daemon=True)
        self._thread.start()
        end = time.monotonic() + 10
        while not self._server.started:
            if time.monotonic() > end:
                raise RuntimeError("stub MCP server did not start")
            time.sleep(0.02)

    def tool_calls(self, tool: str) -> list[dict[str, Any]]:
        with self._lock:
            return [c for c in self.calls if c["tool"] == tool]

    def close(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=8)
        try:
            self._sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- byte recorder between the agents

class RecordingProxy:
    """TCP relay that keeps every byte in both directions, per connection, so assertions are about
    the wire and not about either SDK's account of it. One instance fronts one upstream port."""

    def __init__(self) -> None:
        self._lsock = free_listen_socket()
        self.port = self._lsock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.upstream_port: int | None = None
        self.conns: list[dict[str, bytearray]] = []   # {"up": client->server bytes, "down": server->client bytes}
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        t = threading.Thread(target=self._accept, daemon=True)
        t.start()
        self._threads.append(t)

    def _accept(self) -> None:
        self._lsock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                c, _ = self._lsock.accept()
            except (TimeoutError, OSError):
                continue
            t = threading.Thread(target=self._relay, args=(c,), daemon=True)
            t.start()
            self._threads.append(t)

    def _relay(self, c: socket.socket) -> None:
        try:
            u = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=5)
        except OSError:
            c.close()
            return
        rec = {"up": bytearray(), "down": bytearray()}
        with self._lock:
            self.conns.append(rec)
        try:
            while not self._stop.is_set():
                r, _, _ = select.select([c, u], [], [], 0.1)
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    with self._lock:
                        rec["up" if s is c else "down"].extend(data)
                    (u if s is c else c).sendall(data)
        except OSError:
            pass
        finally:
            c.close()
            u.close()

    def request_bytes(self) -> bytes:
        with self._lock:
            return b"".join(bytes(c["up"]) for c in self.conns)

    def response_bytes(self) -> bytes:
        with self._lock:
            return b"".join(bytes(c["down"]) for c in self.conns)

    def requests(self) -> list[dict[str, Any]]:
        """Every HTTP request seen, parsed from the recorded bytes: method, path, headers (lower-case
        names, list of values), body bytes."""
        out: list[dict[str, Any]] = []
        with self._lock:
            streams = [bytes(c["up"]) for c in self.conns]
        for buf in streams:
            while buf:
                head, sep, rest = buf.partition(b"\r\n\r\n")
                if not sep:
                    break
                lines = head.decode("latin-1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers: dict[str, list[str]] = {}
                for line in lines[1:]:
                    k, _, v = line.partition(":")
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
                n = int(headers.get("content-length", ["0"])[0])
                out.append({"method": method, "path": path, "headers": headers, "body": rest[:n]})
                buf = rest[n:]
        return out

    def close(self) -> None:
        self._stop.set()
        self._lsock.close()
        for t in self._threads:
            t.join(timeout=2)


# --------------------------------------------------------------------------- the real worker process

class WorkerProcess:
    """Starts `agents/worker_ts/src/main.ts` under Node and waits for its one-line JSON ready message."""

    def __init__(self, authz: StubAuthz, mcp: StubMcp, *, faults: tuple[str, ...] = (), coordinator_token: str | None = None,
                 public_url: str | None = None, mcp_timeout_ms: int = 8000, extra_args: tuple[str, ...] = (),
                 mcp_url: str | None = None) -> None:
        self.coordinator_token = coordinator_token or ("coord-" + secrets.token_urlsafe(24))
        args = ["node", str(WORKER_MAIN), "--port", "0", "--authz-url", authz.url, "--mcp-url", mcp_url or mcp.url,
                "--mcp-timeout-ms", str(mcp_timeout_ms)]
        if public_url:
            args += ["--public-url", public_url]
        for f in faults:
            args += ["--fault", f]
        args += list(extra_args)
        env = {k: v for k, v in os.environ.items() if not k.startswith("AA_")}
        # Secrets go by environment, never on the command line (visible in `ps`).
        env.update({"AA_WORKER_CLIENT_ID": WORKER_ID, "AA_WORKER_CLIENT_SECRET": authz.clients[WORKER_ID],
                    "AA_COORDINATOR_TOKEN": self.coordinator_token, "NODE_NO_WARNINGS": "1"})
        self.proc = subprocess.Popen(args, cwd=WORKER_DIR, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.stderr_lines: list[str] = []
        self._err = threading.Thread(target=self._drain, daemon=True)
        self._err.start()
        self.ready = self._read_ready()
        self.port = int(self.ready["port"])
        self.url = public_url or f"http://127.0.0.1:{self.port}"

    def _drain(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_lines.append(line.rstrip("\n"))

    def _read_ready(self) -> dict[str, Any]:
        assert self.proc.stdout is not None
        box: list[str] = []
        t = threading.Thread(target=lambda: box.append(self.proc.stdout.readline()), daemon=True)
        t.start()
        t.join(timeout=20)
        if not box or not box[0].strip():
            self.stop()
            raise RuntimeError("worker did not print a ready line; stderr:\n" + "\n".join(self.stderr_lines[-30:]))
        return json.loads(box[0])

    def wait_exit(self, timeout: float = 10.0) -> int | None:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self) -> int | None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass
        return self.proc.returncode


class Rig:
    """One stub authz, one stub MCP server, any number of workers. `close()` stops everything and
    returns the list of ports that are still listening (must be empty)."""

    def __init__(self) -> None:
        self.authz = StubAuthz()
        self.mcp = StubMcp(self.authz)
        self.workers: list[WorkerProcess] = []
        self.proxies: list[RecordingProxy] = []

    def worker(self, **kw: Any) -> WorkerProcess:
        w = WorkerProcess(self.authz, self.mcp, **kw)
        self.workers.append(w)
        return w

    def proxied_worker(self, **kw: Any) -> tuple[WorkerProcess, RecordingProxy]:
        p = RecordingProxy()
        self.proxies.append(p)
        w = self.worker(public_url=p.url, **kw)
        p.upstream_port = w.port
        return w, p

    def mcp_proxy(self) -> RecordingProxy:
        """A byte recorder in front of the stub MCP server; give its URL + "/mcp" to the worker."""
        p = RecordingProxy()
        p.upstream_port = self.mcp.port
        self.proxies.append(p)
        return p

    def close(self) -> dict[str, Any]:
        ports = [self.authz.port, self.mcp.port, *[w.port for w in self.workers], *[p.port for p in self.proxies]]
        alive = []
        for w in self.workers:
            w.stop()
            if w.proc.poll() is None:
                alive.append(w.proc.pid)
        for p in self.proxies:
            p.close()
        self.mcp.close()
        self.authz.close()
        return {"still_listening": [p for p in ports if not wait_port_closed(p)], "still_running": alive}
