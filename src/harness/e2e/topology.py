"""One fresh topology per scenario (AA-018). Loopback only, ephemeral ports, per-run secrets.

Real components, unmodified:
  * services/authz        AuthzServer                      } in this process, started through
  * services/sor_erp      ErpServer + PepTokenValidator    } services/erp_mcp/testbed.py (Testbed),
  * services/erp_mcp      ErpMcpServer + Enforcer + Cedar  } with the real system clock
  * agents/worker_ts      `node src/main.ts` as a subprocess
Harness parts (not components): `AuthzForwardProxy`, used only by scenarios that need an ordering
hook or the worker's token (S10, S15), and the teardown checks.
"""
from __future__ import annotations

import http.client
import json
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

ROOT = pathlib.Path(__file__).resolve().parents[2]
for _p in (str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from services.authz.core import system_clock  # noqa: E402
from services.erp_mcp.testbed import Testbed  # noqa: E402

HOST = "127.0.0.1"
WORKER_DIR = ROOT / "agents" / "worker_ts"


def http_json(port: int, method: str, path: str, *, headers: dict[str, str] | None = None, body: Any = None,
              timeout: float = 10.0) -> tuple[int, Any]:
    """One loopback HTTP call. Returns (status, parsed JSON or None)."""
    conn = http.client.HTTPConnection(HOST, port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            return resp.status, (json.loads(raw) if raw else None)
        except ValueError:
            return resp.status, None
    finally:
        conn.close()


class AuthzForwardProxy:
    """Harness hook, NOT a component. Forwards every request byte-for-byte in meaning (method, path,
    Authorization, body) to the real authorization server. `on_token(answer)` runs after the real
    server has answered 200 to POST /token and before that answer goes back to the worker."""

    def __init__(self, authz_port: int, on_token: Callable[[dict], None] | None = None):
        self._authz_port, self._on_token = authz_port, on_token
        self.requests: list[dict[str, Any]] = []        # method, path, status only; never a credential
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):  # noqa: D401
                pass

            def _forward(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else None
                conn = http.client.HTTPConnection(HOST, proxy._authz_port, timeout=10)
                try:
                    hdrs = {k: v for k, v in self.headers.items() if k.lower() in ("authorization", "content-type")}
                    conn.request(self.command, self.path, body=body, headers=hdrs)
                    resp = conn.getresponse()
                    raw, status = resp.read(), resp.status
                finally:
                    conn.close()
                proxy.requests.append({"method": self.command, "path": self.path, "status": status})
                if self.command == "POST" and self.path == "/token" and status == 200 and proxy._on_token:
                    try:
                        proxy._on_token(json.loads(raw))
                    except Exception as e:  # noqa: BLE001
                        proxy.requests.append({"hook_error": type(e).__name__})
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _forward

        self._httpd = ThreadingHTTPServer((HOST, 0), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                        name="e2e-authz-proxy")
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}"

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join()


class Topology:
    def __init__(self, log_dir: pathlib.Path, *, worker_faults: list[str] | None = None,
                 proxy_on_token: Callable[[dict], None] | None = None, use_proxy: bool = False,
                 testbed_kw: dict[str, Any] | None = None):
        self.log_dir = log_dir
        self._testbed_kw = dict(testbed_kw or {})                 # tests only (AA-045: exchange_limits)
        self.worker_faults = list(worker_faults or [])
        self._use_proxy, self._proxy_on_token = use_proxy or proxy_on_token is not None, proxy_on_token
        self.tb: Testbed | None = None
        self.proxy: AuthzForwardProxy | None = None
        self.worker: subprocess.Popen | None = None
        self.worker_url: str | None = None
        self.worker_ready: dict[str, Any] | None = None
        self.coordinator_token = secrets.token_urlsafe(24)       # the shared static A2A bearer (agents README, limits)
        self.observer_token = secrets.token_urlsafe(24)          # AA-019: the verifier's read-only credential on the worker
        self.ports: dict[str, int] = {}
        self._stderr = None

    def start(self) -> "Topology":
        self.log_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.tb = Testbed(clock=system_clock, erp_timeout_s=5.0, **self._testbed_kw).start()
            tb = self.tb
            self.ports.update(authz=tb.authz.port, erp_write=tb.erp.write_port, erp_audit=tb.erp.audit_port,
                              mcp=tb.mcp.port, decision_audit=tb.mcp.audit_port)
            authz_url_for_worker = tb.authz_url
            if self._use_proxy:
                self.proxy = AuthzForwardProxy(tb.authz.port, self._proxy_on_token)
                self.ports["harness_authz_proxy"] = self.proxy.port
                authz_url_for_worker = self.proxy.url
            self._stderr = open(self.log_dir / "worker.stderr.log", "wb")
            env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""),
                   "AA_WORKER_CLIENT_SECRET": tb.client_secrets["worker-ts"],
                   "AA_COORDINATOR_TOKEN": self.coordinator_token, "AA_OBSERVER_TOKEN": self.observer_token}
            # AA-051: the worker's task index survives a restart of the worker within this topology
            argv = ["node", "src/main.ts", "--port", "0", "--authz-url", authz_url_for_worker, "--mcp-url", tb.mcp_url,
                    "--state-dir", str((self.log_dir / "worker-state").resolve())]
            for f in self.worker_faults:
                argv += ["--fault", f]
            (self.log_dir / "worker.argv.json").write_text(json.dumps(argv) + "\n")
            self.worker = subprocess.Popen(argv, cwd=WORKER_DIR, env=env, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=self._stderr)
            line: list[bytes] = []
            t = threading.Thread(target=lambda: line.append(self.worker.stdout.readline()), daemon=True)
            t.start()
            t.join(30)
            if not line or not line[0].strip():
                raise RuntimeError("the worker printed no ready line (exit code %s)" % self.worker.poll())
            self.worker_ready = json.loads(line[0])
            (self.log_dir / "worker.ready.json").write_text(json.dumps(self.worker_ready, indent=1) + "\n")
            self.worker_url = self.worker_ready["url"]
            self.ports["worker"] = int(self.worker_ready["port"])
        except BaseException:
            self.stop()
            raise
        return self

    def stop(self) -> dict[str, Any]:
        """Stop everything, then check that nothing is left. Returns the teardown report."""
        report: dict[str, Any] = {"worker_exit_code": None, "worker_killed": False}
        if self.worker is not None:
            if self.worker.poll() is None:
                self.worker.terminate()
                try:
                    self.worker.wait(5)
                except subprocess.TimeoutExpired:
                    self.worker.kill()
                    self.worker.wait(5)
                    report["worker_killed"] = True
            report["worker_exit_code"] = self.worker.returncode
            if self.worker.stdout:
                self.worker.stdout.close()
        if self._stderr is not None:
            self._stderr.close()
            self._stderr = None
        if self.proxy is not None:
            self.proxy.stop()
            self.proxy = None
        if self.tb is not None:
            self.tb.stop()
            self.tb = None
        listening = {}
        deadline = time.monotonic() + 3
        while True:
            listening = {name: port for name, port in self.ports.items() if _listening(port)}
            if not listening or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        children = _children()
        report.update(ports_checked=dict(self.ports), ports_still_listening=listening, child_processes=children,
                      clean=not listening and not children and (self.worker is None or self.worker.poll() is not None))
        return report


def _listening(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return s.connect_ex((HOST, port)) == 0
    finally:
        s.close()


def _children() -> list[str]:
    """Live child processes of this process, as `pid command` (pgrep does not list itself)."""
    try:
        out = subprocess.run(["pgrep", "-lP", str(os.getpid())], capture_output=True, text=True, timeout=5).stdout
    except Exception as e:  # noqa: BLE001
        return ["pgrep failed: %s" % type(e).__name__]
    return [ln for ln in out.splitlines() if ln.strip() and " pgrep" not in ln]
