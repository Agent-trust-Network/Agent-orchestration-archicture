"""HTTP listener for the simulated authorization server. Binds 127.0.0.1 only. HTTP Basic per client."""
from __future__ import annotations

import base64
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlsplit

import aa_contracts as aa

from .core import AuthzCore, AuthzError, Clock

HOST = "127.0.0.1"
MAX_BODY = 64 * 1024
_GRANT_PATH = re.compile(r"^/grants/([A-Za-z0-9-]{1,128})(/revoke|/approve|/calls)?$")


class _Listener(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "authz-sim"
    sys_version = ""
    timeout = 10

    def log_message(self, format, *args):  # noqa: A002 - nothing is written, so no credential can leak here
        pass

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._method_not_allowed
        raise AttributeError(name)

    def _method_not_allowed(self):
        self._body()
        self._json(405, {"error": "method_not_allowed"}, {"Allow": "GET, POST"})

    def _json(self, status: int, payload: Any, headers: Mapping[str, str] | None = None) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> bytes | None:
        """The raw body, or None when it is unusable (bad or oversized Content-Length)."""
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            n = int(length)
        except ValueError:
            return None
        if n < 0 or n > MAX_BODY:
            return None
        return self.rfile.read(n)

    def _caller(self, core: AuthzCore) -> str | None:
        value = self.headers.get("Authorization") or ""
        scheme, _, blob = value.partition(" ")
        if scheme.lower() != "basic":
            return None
        try:
            client_id, sep, secret = base64.b64decode(blob.strip(), validate=True).decode("utf-8").partition(":")
        except Exception:
            return None
        if not sep:
            return None
        return core.authenticate(client_id, secret)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method: str) -> None:
        core: AuthzCore = self.server.core
        raw = self._body()
        caller = self._caller(core)
        if caller is None:
            return self._json(401, {"error": "invalid_client"}, {"WWW-Authenticate": 'Basic realm="authz-sim"'})
        url = urlsplit(self.path)
        try:
            if raw is None:
                raise AuthzError(400, "invalid_request", "bad or oversized body")
            if method == "GET":
                return self._get(core, caller, url)
            if url.query:
                raise AuthzError(400, "invalid_request", "POST takes no query parameters")
            body = None
            if raw.strip():
                try:
                    body = aa.parse_json(raw)
                except Exception as e:
                    raise AuthzError(400, "invalid_request", "invalid JSON: %s" % str(e)[:120])
            if url.path == "/grants":
                return self._json(201, core.mint_grant(caller, body))
            if url.path == "/token":
                return self._json(200, core.redeem(caller, body))
            if url.path == "/introspect":
                return self._json(200, core.introspect(caller, body))
            m = _GRANT_PATH.match(url.path)
            if m and m.group(2):
                if body not in (None, {}):
                    raise AuthzError(400, "invalid_request", "this call takes no body")
                fn = {"/revoke": core.revoke, "/approve": core.approve, "/calls": core.count_call}[m.group(2)]
                return self._json(200, fn(caller, m.group(1)))
            raise AuthzError(404, "not_found")
        except AuthzError as e:
            payload = {"error": e.error}
            if e.detail:
                payload["detail"] = e.detail
            self._json(e.status, payload)
        except Exception:
            self._json(500, {"error": "server_error"})

    def _get(self, core: AuthzCore, caller: str, url) -> None:
        if url.path in ("/audit/grants", "/audit/events"):
            try:
                pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=bool(url.query))
            except ValueError:
                raise AuthzError(400, "invalid_request", "bad query")
            if any(k != "task_id" for k, _ in pairs) or len(pairs) > 1:
                raise AuthzError(400, "invalid_request", "the only parameter is task_id, once")
            task_id = pairs[0][1] if pairs else None
            fn = core.audit_grants if url.path == "/audit/grants" else core.audit_events
            return self._json(200, fn(caller, task_id))
        m = _GRANT_PATH.match(url.path)
        if m and not m.group(2) and not url.query:
            return self._json(200, core.grant_task(caller, m.group(1)))
        raise AuthzError(404, "not_found")


class AuthzServer:
    """The simulated authorization server as an in-process object: ``start()`` / ``stop()``.

    ``principals`` maps client id to ``{"kind", "secret"}``; see ``AuthzCore``.
    """

    def __init__(self, principals: Mapping[str, Mapping[str, str]], *, port: int = 0, clock: Clock | None = None,
                 verifier_id: str = "verifier", max_token_ttl_s: int = 300):
        self.core = AuthzCore(principals, clock=clock, verifier_id=verifier_id, max_token_ttl_s=max_token_ttl_s)
        self._port_wanted = port
        self._httpd: _Listener | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None

    @property
    def url(self) -> str:
        return "http://%s:%d" % (HOST, self.port)

    def start(self) -> "AuthzServer":
        if self._httpd is not None:
            raise RuntimeError("already started")
        self._httpd = _Listener((HOST, self._port_wanted), _Handler)
        self._httpd.core = self.core
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                        name="authz-sim")
        self._thread.start()
        return self

    def stop(self) -> None:
        """Closes the listener. State is kept, so ``start()`` again resumes on a new or the same port."""
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join()
        self._httpd = self._thread = None

    def restart_same_port(self) -> "AuthzServer":
        self._port_wanted = self.port or self._port_wanted
        return self.start()

    def events(self) -> list[dict[str, Any]]:
        return self.core.events()

    def __enter__(self) -> "AuthzServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
