"""The enforcement point's decision log and its read-only audit listener.

Append-only in memory. The listener is on its own port, takes one static bearer credential (the
verifier's), answers GET only, and is handed nothing that can write. It serves the decision log
(`GET /audit/decisions`) and, when it was given one, the MCP exchange log (AA-020, AA-045; see
`exchange_log.py`):

  GET /audit/mcp-exchanges?task_id=&since=&cursor=&limit=
      with task_id: {records, complete, next_cursor, as_of, task: {state, stored, dropped, cap}}.
      `complete` is about that task only: false on a page that is not the last, when the task's
      own records went over its cap, and when the task was (or may have been) evicted.
      without task_id: everything kept, {records, complete, next_cursor, as_of, dropped}.
  GET /audit/mcp-unattributed?from=&to=
      {records: one per minute, complete, next_cursor: null, as_of, totals, sample}.
"""
from __future__ import annotations

import base64
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

import aa_contracts as aa

from .exchange_log import normal_ts

HOST = "127.0.0.1"
DEFAULT_LIMIT = 100
MAX_LIMIT = 500


class DecisionLog:
    def __init__(self):
        self._records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def append(self, decision: aa.PolicyDecision) -> dict[str, Any]:
        record = decision.to_dict()
        aa.validate(record, "PolicyDecision")         # nothing that breaks the shared contract is ever logged
        with self._lock:
            self._records.append(record)
        return record

    def page(self, task_id: str | None, grant_id: str | None, after: int, limit: int) -> tuple[list[dict], int | None]:
        """Records with index >= ``after`` that match, up to ``limit``; and the index to continue from, if any."""
        with self._lock:
            out: list[dict] = []
            for i in range(after, len(self._records)):
                rec = self._records[i]
                if (task_id is None or rec.get("task_id") == task_id) and (grant_id is None or rec.get("grant_id") == grant_id):
                    if len(out) == limit:
                        return out, i
                    out.append(json.loads(json.dumps(rec)))
            return out, None

    def all(self) -> list[dict[str, Any]]:
        return self.page(None, None, 0, 10 ** 9)[0]


def _cursor(i: int) -> str:
    return base64.urlsafe_b64encode(json.dumps({"c": "dec", "k": i}).encode()).decode().rstrip("=")


def _uncursor(text: str, kind: str = "dec") -> int:
    obj = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    if not isinstance(obj, dict) or obj.get("c") != kind or type(obj.get("k")) is not int or obj["k"] < 0:
        raise ValueError("bad cursor")
    return obj["k"]


def _exchange_cursor(seq: int, kind: str = "mcpx") -> str:
    return base64.urlsafe_b64encode(json.dumps({"c": kind, "k": seq}).encode()).decode().rstrip("=")


class _Listener(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "erp-mcp-decisions"
    sys_version = ""
    timeout = 10

    def log_message(self, format, *args):  # noqa: A002
        pass

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._not_allowed
        raise AttributeError(name)

    def _not_allowed(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if 0 < n <= 65536:
                self.rfile.read(n)
        except ValueError:
            pass
        self._json(405, {"error": "method_not_allowed"}, {"Allow": "GET"})

    def _json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        srv = self.server
        scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(token.strip().encode("utf-8", "surrogateescape"),
                                                                  srv.audit_token.encode("utf-8")):
            return self._json(401, {"error": "invalid_audit_token"})
        url = urlsplit(self.path)
        has_log = getattr(srv, "exchanges", None) is not None
        exchanges = url.path == "/audit/mcp-exchanges" and has_log
        unattributed = url.path == "/audit/mcp-unattributed" and has_log
        if url.path != "/audit/decisions" and not exchanges and not unattributed:
            return self._json(404, {"error": "not_found"})
        allowed = ("from", "to") if unattributed else ("task_id", "since", "cursor", "limit") if exchanges \
            else ("task_id", "grant_id", "cursor", "limit")
        try:
            pairs = parse_qsl(url.query, keep_blank_values=True, strict_parsing=bool(url.query))
            params: dict[str, str] = {}
            for k, v in pairs:
                if k not in allowed or k in params:
                    raise ValueError("unknown or repeated parameter")     # a filter is never silently ignored
                params[k] = v
            limit = DEFAULT_LIMIT
            if "limit" in params:
                if not (params["limit"].isascii() and params["limit"].isdigit()) or not 1 <= int(params["limit"]) <= MAX_LIMIT:
                    raise ValueError("bad limit")
                limit = int(params["limit"])
            by_task = exchanges and "task_id" in params
            after = _uncursor(params["cursor"], ("mcpt" if by_task else "mcpx") if exchanges else "dec") \
                if "cursor" in params else 0
            times = {k: normal_ts(params[k]) for k in ("from", "to", "since") if k in params}
            if "since" in params and not by_task:
                raise ValueError("since goes with task_id")
        except Exception:
            return self._json(400, {"error": "bad_query"})
        as_of = aa.format_ts(srv.clock())
        if unattributed:
            out = srv.exchanges.unattributed(times.get("from"), times.get("to"))
            return self._json(200, dict(out, next_cursor=None, as_of=as_of))
        if by_task:
            # AA-045. `complete` is about this task only.
            out = srv.exchanges.task_page(params["task_id"], after, limit, times.get("since"))
            more = out.pop("next")
            return self._json(200, dict(out, next_cursor=_exchange_cursor(more, "mcpt") if more is not None else None,
                                        as_of=as_of))
        if exchanges:
            # Everything kept. `complete` is true only on the last page and while nothing is missing from it.
            records, more, dropped = srv.exchanges.page(None, after, limit)
            return self._json(200, {"records": records, "complete": more is None and dropped == 0,
                                    "next_cursor": _exchange_cursor(more) if more is not None else None,
                                    "as_of": as_of, "dropped": dropped})
        records, more = srv.log.page(params.get("task_id"), params.get("grant_id"), after, limit)
        self._json(200, {"records": records, "complete": more is None,
                         "next_cursor": _cursor(more) if more is not None else None,
                         "as_of": aa.format_ts(srv.clock())})


class DecisionAuditServer:
    def __init__(self, log: DecisionLog, audit_token: str, clock: Callable[[], Any], port: int = 0,
                 daemon: bool = False, exchanges: Any = None):
        self._daemon = daemon
        self._exchanges = exchanges
        if not isinstance(audit_token, str) or len(audit_token) < 16:
            raise ValueError("the decision audit credential must be at least 16 characters")
        self._log, self._token, self._clock, self._port_wanted = log, audit_token, clock, port
        self._httpd: _Listener | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None

    @property
    def url(self) -> str:
        return "http://%s:%d" % (HOST, self.port)

    def start(self) -> "DecisionAuditServer":
        self._httpd = _Listener((HOST, self._port_wanted), _Handler)
        self._httpd.log, self._httpd.audit_token, self._httpd.clock = self._log, self._token, self._clock
        self._httpd.exchanges = self._exchanges
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                        name="erp-mcp-decisions", daemon=self._daemon)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join()
        self._httpd = self._thread = None
