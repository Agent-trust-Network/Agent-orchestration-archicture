"""A tiny stub of the ERP audit API (loopback, ephemeral port) for HttpAuditSource tests.
It is written here from the HTTP contract; it does not import services/sor_erp."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = "audit-token-for-tests"
CLIENT_ID = "verifier"
CLIENT_SECRET = "verifier-secret-for-tests"


def basic(client_id=CLIENT_ID, secret=CLIENT_SECRET) -> str:
    import base64
    return "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()


class StubAudit:
    """`behaviour` picks a fault; `records` is the full collection, paged by integer cursor."""

    def __init__(self, records, *, as_of="2026-11-16T10:00:11Z", behaviour="ok", token=TOKEN, grants=(),
                 events=(), grants_behaviour="ok", content_type="application/json", decisions=(), exchanges=(),
                 unattributed=()):
        self.exchanges = list(exchanges)
        self.unattributed = list(unattributed)
        self.decisions = [d if isinstance(d, dict) else d.to_dict() for d in decisions]
        self.grants = [g if isinstance(g, dict) else g.to_dict() for g in grants]
        self.events = list(events)
        self.grants_behaviour = grants_behaviour
        self.content_type = content_type
        self.records = list(records)
        self.as_of = as_of
        self.behaviour = behaviour
        self.token = token
        self.requests: list[dict] = []
        self.snapshot_version = 7
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, body: bytes, ctype=None, headers=()):
                ctype = stub.content_type if ctype is None else ctype
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                url = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(url.query).items()}
                stub.requests.append({"path": url.path, "query": q,
                                      "authorization": self.headers.get("Authorization")})
                b = stub.behaviour
                if url.path in ("/audit/grants", "/audit/events"):
                    return self._authz(url.path, q)
                if url.path == "/audit/mcp-exchanges":                      # AA-020, the enforcement point's listener
                    if self.headers.get("Authorization") != "Bearer " + stub.token:
                        return self._send(401, b'{"error": "invalid_audit_token"}')
                    rows = [e for e in stub.exchanges if "task_id" not in q or e["task_id"] == q["task_id"]]
                    return self._send(200, json.dumps({"records": rows, "complete": True, "next_cursor": None,
                                                       "as_of": stub.as_of, "dropped": 0}).encode())
                if url.path == "/audit/mcp-unattributed":                   # AA-045: per-minute counts, none here
                    if self.headers.get("Authorization") != "Bearer " + stub.token:
                        return self._send(401, b'{"error": "invalid_audit_token"}')
                    return self._send(200, json.dumps({"records": stub.unattributed, "complete": True,
                                                       "next_cursor": None, "as_of": stub.as_of}).encode())
                if self.headers.get("Authorization") != f"Bearer {stub.token}":
                    return self._send(401, b'{"error":"invalid_audit_token"}')
                if url.path == "/elsewhere":
                    return self._send(200, json.dumps({"records": [{"po_id": "FROM-REDIRECT",
                                                                    "stamped_grant_id": q.get("stamped_grant_id")}],
                                                       "complete": True, "next_cursor": None, "as_of": stub.as_of,
                                                       "snapshot_version": 1}).encode())
                if url.path == "/audit/decisions":          # the enforcement point's decision log (AA-034)
                    rows = [d for d in stub.decisions
                            if all(d.get(k) == q[k] for k in ("task_id", "grant_id") if k in q)]
                    return self._send(200, json.dumps({"records": rows, "complete": True, "next_cursor": None,
                                                       "as_of": stub.as_of}).encode())
                if url.path != "/audit/purchase-orders":
                    return self._send(404, b'{"error":"not_found"}')
                if b == "http_500":
                    return self._send(500, b'{"error":"boom"}')
                if b == "http_503":
                    return self._send(503, b'{"error":"audit_unavailable"}')
                if b == "redirect":
                    return self._send(302, b"", headers=[("Location", "/elsewhere?" + url.query)])
                if b == "not_json":
                    return self._send(200, b"<html>login</html>", ctype="text/html")
                if b == "truncated_json":
                    return self._send(200, b'{"records": [{"po_id": "PO-1"')
                if b == "wrong_shape":
                    return self._send(200, json.dumps({"data": {"items": stub.records}, "status": "ok"}).encode())
                if b == "top_level_list":
                    return self._send(200, json.dumps(stub.records).encode())
                if b == "slow":
                    time.sleep(1.5)
                recs = [r for r in stub.records
                        if all(r.get(k) == q[k] for k in ("stamped_grant_id", "vendor_id", "status", "po_id")
                               if k in q)
                        and ("updated_after" not in q or str(r.get("updated_at")) > q["updated_after"])]
                if b == "ignores_filter":
                    recs = list(stub.records)
                limit = int(q.get("limit", "100"))
                start = int(q.get("cursor", "0"))
                page = recs[start:start + limit]
                more = start + limit < len(recs)
                body = {"records": page, "complete": not more, "next_cursor": str(start + limit) if more else None,
                        "as_of": stub.as_of, "snapshot_version": stub.snapshot_version}
                if b == "missing_as_of":
                    del body["as_of"]
                if b == "missing_complete":
                    del body["complete"]
                if b == "missing_next_cursor":
                    del body["next_cursor"]
                if b == "missing_snapshot_version":
                    del body["snapshot_version"]
                if b == "complete_string":
                    body["complete"] = "true"
                if b == "records_object":
                    body["records"] = {"0": page}
                if b == "record_not_object":
                    body["records"] = page + ["PO-9"]
                if b == "truncated_no_cursor":
                    body.update(records=page[:1], complete=False, next_cursor=None)
                if b == "complete_with_cursor":
                    body.update(complete=True, next_cursor="1")
                if b == "cursor_loop":
                    body.update(complete=False, next_cursor="0")
                if b == "endless":
                    body.update(complete=False, next_cursor=str(start + 1))
                if b == "page_over_limit":
                    body["records"] = page + page + [dict(page[0])] * limit if page else page
                if b == "snapshot_changes" and start > 0:
                    body["snapshot_version"] = stub.snapshot_version + 1
                if b == "fail_second_page" and start > 0:
                    return self._send(502, b"bad gateway", ctype="text/plain")
                if b == "bad_as_of":
                    body["as_of"] = "now"
                if b == "nan":
                    return self._send(200, b'{"records":[{"total_minor":NaN}],"complete":true,"next_cursor":null,'
                                           b'"as_of":"2026-11-16T10:00:11Z","snapshot_version":1}')
                if b == "duplicate_keys":
                    return self._send(200, b'{"records":[],"complete":false,"complete":true,"next_cursor":null,'
                                           b'"as_of":"2026-11-16T10:00:11Z","snapshot_version":1}')
                if b == "huge":
                    body["records"] = [{"pad": "x" * 1024} for _ in range(3000)]
                if b == "same_record_on_every_page":
                    body["records"] = stub.records[:1]
                if b == "deep_record":
                    raw = json.dumps(body).replace('"complete"', '"complete"', 1)
                    raw = raw.replace('"po_id"', '"x": %s, "po_id"' % ("[" * 3000 + "]" * 3000), 1)
                    return self._send(200, raw.encode())
                if b == "many_nodes":
                    body["records"] = [dict(page[0], lines=[[0] * 50] * 5000)] if page else page
                self._send(200, json.dumps(body).encode())

            def _authz(self, path, q):
                """The authorization server's audit endpoints: HTTP Basic, {records, complete, as_of}."""
                g = stub.grants_behaviour
                if self.headers.get("Authorization") != basic():
                    return self._send(401, b'{"error":"invalid_client"}')
                if g == "http_500":
                    return self._send(500, b'{"error":"server_error"}')
                if g == "redirect":
                    return self._send(302, b"", headers=[("Location", "/elsewhere")])
                if g == "not_json":
                    return self._send(200, b"<html>login</html>")
                if g == "slow":
                    time.sleep(1.5)
                rows = stub.grants if path == "/audit/grants" else stub.events
                rows = [r for r in rows if "task_id" not in q or r.get("task_id") == q["task_id"]]
                body = {"records": rows, "complete": True, "as_of": stub.as_of}
                if g == "incomplete":
                    body["complete"] = False
                if g == "missing_complete":
                    del body["complete"]
                if g == "missing_as_of":
                    del body["as_of"]
                if g == "complete_string":
                    body["complete"] = "true"
                if g == "records_object":
                    body["records"] = {"0": rows}
                if g == "record_not_object":
                    body["records"] = rows + ["grant-9"]
                if g == "next_cursor":
                    body["next_cursor"] = "1"
                if g == "top_level_list":
                    return self._send(200, json.dumps(rows).encode())
                if g == "text_html":
                    return self._send(200, json.dumps(body).encode(), ctype="text/html")
                if g == "deep":
                    raw = json.dumps(body).replace('"complete"', '"x": %s, "complete"' % ("[" * 3000 + "]" * 3000))
                    return self._send(200, raw.encode())
                if g == "huge":
                    body["pad"] = "x" * 3_000_000
                if g == "echo_secret":
                    return self._send(500, ("bad " + CLIENT_SECRET).encode())
                self._send(200, json.dumps(body).encode())

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):   # clients hang up on purpose in fault tests
                pass

        self.httpd = Quiet(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.01), daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(2)
