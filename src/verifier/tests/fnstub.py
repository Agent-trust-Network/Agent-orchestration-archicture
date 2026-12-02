"""A loopback HTTP stub whose answers are computed by a function: `answer(path, query, n)` returns
(status, body) or (status, body, content_type); a dict or list body is sent as JSON, bytes as they
are. `n` counts requests from 1. Every request is kept in `.requests`."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class FnStub:
    def __init__(self, answer):
        self.requests: list[dict] = []
        stub = self
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
                with lock:
                    stub.requests.append({"path": url.path, "query": query,
                                          "authorization": self.headers.get("Authorization")})
                    n = len(stub.requests)
                out = answer(url.path, query, n)
                status, body = out[0], out[1]
                ctype = out[2] if len(out) > 2 else "application/json"
                raw = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass

        self.httpd = Quiet(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.base_url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        self._thread = threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.01), daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(2)
