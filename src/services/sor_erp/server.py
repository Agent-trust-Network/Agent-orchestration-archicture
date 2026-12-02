"""HTTP listeners for the simulated ERP: write API, read-only audit API, optional admin API.

All listeners bind 127.0.0.1 only. Each has its own credential.
"""
from __future__ import annotations

import base64
import hmac
import json
import os
import re
import shutil
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .auth import PO_CANCEL, PO_CREATE, PO_READ, PO_SUBMIT, Denied, TokenValidator, is_valid_context, token_fingerprint
from . import textrules
from .faults import Faults
from .store import STATUSES, AuditReader, Clock, Store, StoreError, format_ts, parse_ts, system_clock

HOST = "127.0.0.1"
MAX_BODY = 64 * 1024
MAX_SAFE_INT = 2 ** 53 - 1
MAX_LINES = 200
MAX_QTY = 10 ** 9
MAX_UNIT_PRICE = 10 ** 12
DEFAULT_LIMIT = 100
MAX_LIMIT = 500

_PO_PATH = re.compile(r"/purchase-orders/(%s)(/submit|/cancel)?" % textrules.PO_ID.pattern)
#: the reason under which a request refused for its text (AA-041) is written to the denials
INVALID_INPUT = "invalid_input"
_CREATE_FIELDS = {"vendor_id", "currency", "lines", "total_minor", "idempotency_key"}
_LINE_FIELDS = {"sku", "qty", "unit_price_minor"}
_STAMP_WORDS = ("stamped", "grant", "task", "principal")


class BadRequest(Exception):
    def __init__(self, code: str, detail: str = "", status: int = 400, denial: str | None = None):
        super().__init__(code)
        self.code, self.detail, self.status = code, detail, status
        #: if set, the refusal is written to the denials under this reason
        self.denial = denial


def _bad_identifier(name: str) -> BadRequest:
    return BadRequest("invalid_field", textrules.DESCRIPTIONS[name], denial=INVALID_INPUT)


# ---------- strict JSON and body validation ----------

def _reject_float(text: str):
    raise BadRequest("floats_not_allowed", "money and quantities are integers; got %s" % text)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key: %s" % k)
        out[k] = v
    return out


def parse_strict_json(raw: bytes) -> Any:
    """Parse JSON, refusing floats, NaN/Infinity and duplicate keys."""
    try:
        return json.loads(raw.decode("utf-8"), parse_float=_reject_float, parse_constant=_reject_float,
                          object_pairs_hook=_reject_duplicates)
    except BadRequest:
        raise
    except (ValueError, RecursionError) as e:
        raise BadRequest("invalid_json", str(e)[:200])


def stamp_keys(obj: Any) -> list[str]:
    """Keys anywhere in the body that try to name a stamp, grant, task or principal."""
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if any(w in k.lower() for w in _STAMP_WORDS):
                found.append(k)
            found.extend(stamp_keys(v))
    elif isinstance(obj, list):
        for v in obj:
            found.extend(stamp_keys(v))
    return found


def _is_int(v: Any) -> bool:
    return type(v) is int  # bool is not accepted as a number


def lines_total(lines: Any) -> int:
    """Validate order lines and return their total in minor units."""
    if not isinstance(lines, list) or not 1 <= len(lines) <= MAX_LINES:
        raise BadRequest("invalid_field", "lines must be a list of 1 to %d items" % MAX_LINES)
    total = 0
    for line in lines:
        if not isinstance(line, dict):
            raise BadRequest("invalid_field", "each line must be an object")
        extra = set(line) - _LINE_FIELDS
        if extra:
            raise BadRequest("unknown_field", "line: %s" % sorted(extra))
        missing = _LINE_FIELDS - set(line)
        if missing:
            raise BadRequest("missing_field", "line: %s" % sorted(missing))
        sku, qty, price = line["sku"], line["qty"], line["unit_price_minor"]
        if not textrules.is_identifier("sku", sku):
            raise _bad_identifier("sku")
        if not _is_int(qty) or not 1 <= qty <= MAX_QTY:
            raise BadRequest("invalid_field", "qty must be a positive integer")
        if not _is_int(price) or not 0 <= price <= MAX_UNIT_PRICE:
            raise BadRequest("invalid_field", "unit_price_minor must be a non-negative integer of minor units")
        total += qty * price
    if total > MAX_SAFE_INT:
        raise BadRequest("invalid_field", "order total is too large")
    return total


def validate_create(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise BadRequest("body_must_be_object")
    # AA-041: no string a reader could not process is stored, whichever field or key carries it
    problem = textrules.text_problem(body)
    if problem is not None:
        raise BadRequest("invalid_text", problem, denial=INVALID_INPUT)
    extra = set(body) - _CREATE_FIELDS
    if extra:
        raise BadRequest("unknown_field", str(sorted(extra)))
    missing = {"vendor_id", "currency", "lines", "idempotency_key"} - set(body)
    if missing:
        raise BadRequest("missing_field", str(sorted(missing)))
    vendor_id, currency, key = body["vendor_id"], body["currency"], body["idempotency_key"]
    for name in ("vendor_id", "currency", "idempotency_key"):
        if not textrules.is_identifier(name, body[name]):
            raise _bad_identifier(name)
    total = lines_total(body["lines"])
    if "total_minor" in body:
        if not _is_int(body["total_minor"]):
            raise BadRequest("invalid_field", "total_minor must be an integer of minor units")
        if body["total_minor"] != total:
            raise BadRequest("total_mismatch", "lines add up to %d" % total)
    return {"vendor_id": vendor_id, "currency": currency, "lines": body["lines"], "total_minor": total,
            "idempotency_key": key}


# ---------- shared handler plumbing ----------

class _Listener(ThreadingHTTPServer):
    daemon_threads = False   # handler threads are joined on close, so stop() leaves none behind
    block_on_close = True


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # one request per connection
    server_version = "sor-erp-sim"
    sys_version = ""
    timeout = 10

    def log_message(self, format, *args):  # noqa: A002 - quiet by design
        pass

    def __getattr__(self, name: str):
        # Any HTTP method without an explicit handler is refused with 405.
        if name.startswith("do_"):
            return self._method_not_allowed
        raise AttributeError(name)

    def _method_not_allowed(self):
        self._drain()
        self._json(405, {"error": "method_not_allowed"}, {"Allow": self.allow})

    def _json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _error(self, status: int, code: str, detail: str = "") -> None:
        payload = {"error": code}
        if detail:
            payload["detail"] = detail
        self._json(status, payload)

    def _bearer(self) -> str | None:
        value = self.headers.get("Authorization")
        if not value:
            return None
        scheme, _, token = value.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            return None
        return token

    def _read_body(self) -> tuple[bytes, BadRequest | None]:
        length = self.headers.get("Content-Length")
        if length is None:
            return b"", None
        try:
            n = int(length)
        except ValueError:
            return b"", BadRequest("bad_content_length")
        if n < 0:
            return b"", BadRequest("bad_content_length")
        if n > MAX_BODY:
            remaining = min(n, 1024 * 1024)  # drain a bounded amount so the client can read the refusal
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
            return b"", BadRequest("body_too_large", "limit is %d bytes" % MAX_BODY, status=413)
        return self.rfile.read(n), None

    def _drain(self) -> None:
        self._read_body()

    def _token_matches(self, expected: str) -> bool:
        token = self._bearer()
        return token is not None and hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8"))

    def _slow(self, faults: Faults) -> None:
        ms = faults.snapshot()["slow_ms"]
        if ms:
            time.sleep(ms / 1000.0)


# ---------- write API ----------

def _route_write(method: str, path: str):
    """Return (action, po_id, verb), 405, or None for an unknown path."""
    if path == "/purchase-orders":
        return (PO_CREATE, None, None) if method == "POST" else 405
    m = _PO_PATH.fullmatch(path)
    if not m:
        return None
    po_id, suffix = m.group(1), m.group(2)
    if suffix is None:
        return (PO_READ, po_id, None) if method == "GET" else 405
    if method != "POST":
        return 405
    return (PO_SUBMIT, po_id, "submit") if suffix == "/submit" else (PO_CANCEL, po_id, "cancel")


class _WriteHandler(_Handler):
    allow = "GET, POST"

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method: str) -> None:
        srv = self.server
        store: Store = srv.store
        url = urlsplit(self.path)
        raw, body_error = self._read_body()
        route = _route_write(method, url.path)
        action = route[0] if isinstance(route, tuple) else "unrouted"
        token = self._bearer()
        if token is None:
            store.record_denial("missing_token", action, None)
            return self._error(401, "missing_token")
        if route is None:
            return self._error(404, "not_found")
        if route == 405:
            return self._json(405, {"error": "method_not_allowed"}, {"Allow": self.allow})
        action, po_id, verb = route

        body, parse_error = None, body_error
        if parse_error is None and method == "POST" and raw.strip():
            try:
                body = parse_strict_json(raw)
            except BadRequest as e:
                parse_error = e

        # Authenticate before anything else is decided. The stamps come from here and nowhere else.
        fingerprint = token_fingerprint(token)
        try:
            ctx = srv.validator.validate(token, action, self._resource(action, po_id, body))
        except Denied as d:
            store.record_denial(d.reason, action, fingerprint)
            return self._error(d.status, d.reason)
        except Exception:
            store.record_denial("validator_error", action, fingerprint)
            return self._error(503, "validator_error")
        if not is_valid_context(ctx):
            store.record_denial("validator_error", action, fingerprint)
            return self._error(503, "validator_error")

        self._slow(srv.faults)
        if method == "POST" and srv.faults.take_write_failure():
            return self._error(503, "injected_fault")

        try:
            if parse_error is not None:
                raise parse_error
            if method == "POST" and url.query:
                raise BadRequest("unexpected_query", "the write API takes no query parameters")
            if method == "POST" and stamp_keys(body):
                store.record_denial("stamp_injection", action, fingerprint)
                raise BadRequest("stamp_fields_forbidden",
                                 "stamps are set from the validated caller, never from the request")
            if action == PO_CREATE:
                fields = validate_create(body)
                rec, replayed = store.create_po(ctx, **fields)
                return self._json(200 if replayed else 201, {"purchase_order": rec, "idempotent_replay": replayed})
            if action == PO_READ:
                rec = store.get_po(po_id)
                if rec is None:
                    raise StoreError("not_found", 404, po_id)
                return self._json(200, {"purchase_order": rec})
            if body not in (None, {}):
                raise BadRequest("unexpected_body", "submit and cancel take no body")
            return self._json(200, {"purchase_order": store.transition(ctx, po_id, verb)})
        except BadRequest as e:
            if e.denial is not None:
                store.record_denial(e.denial, action, fingerprint)
            return self._error(e.status, e.code, e.detail)
        except StoreError as e:
            return self._error(e.status, e.code, e.detail)

    def _resource(self, action: str, po_id: str | None, body: Any) -> dict[str, Any]:
        res: dict[str, Any] = {"type": "purchase_order", "po_id": po_id}
        if action == PO_CREATE:
            if isinstance(body, dict) and textrules.create_problem(body) is not None:
                # AA-041: the validator is shown a create it cannot allow (no vendor, no currency, no
                # total), so an enforcement point behind it refuses and logs the refusal itself.
                res["total_minor"] = None
                return res
            if isinstance(body, dict):
                for name in ("vendor_id", "currency"):
                    if isinstance(body.get(name), str):
                        res[name] = body[name]
                try:
                    res["total_minor"] = lines_total(body.get("lines"))
                except BadRequest:
                    res["total_minor"] = None
            return res
        existing = self.server.store.get_po(po_id)
        res["exists"] = existing is not None
        if existing is not None:
            for name in ("vendor_id", "currency", "total_minor", "status", "stamped_grant_id"):
                res[name] = existing[name]
        return res


# ---------- audit API (read-only) ----------

_AUDIT_ROUTES = {
    "/audit/purchase-orders": ("po", {"stamped_grant_id", "vendor_id", "status", "updated_after", "po_id"}),
    "/audit/change-log": ("cl", {"po_id", "stamped_grant_id"}),
    "/audit/denials": ("dn", set()),
}


def _encode_cursor(collection: str, key: int) -> str:
    return base64.urlsafe_b64encode(json.dumps({"c": collection, "k": key}).encode()).decode().rstrip("=")


def _decode_cursor(collection: str, text: str) -> int:
    try:
        obj = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
        if obj["c"] != collection or type(obj["k"]) is not int or obj["k"] < 0:
            raise ValueError
        return obj["k"]
    except Exception:
        raise BadRequest("bad_cursor")


class _AuditHandler(_Handler):
    allow = "GET"

    def do_GET(self):
        srv = self.server
        if not self._token_matches(srv.audit_token):
            return self._error(401, "invalid_audit_token")
        url = urlsplit(self.path)
        route = _AUDIT_ROUTES.get(url.path)
        if route is None:
            return self._error(404, "not_found")
        faults = srv.faults.snapshot()
        self._slow(srv.faults)
        if faults["audit_unavailable"]:
            return self._error(503, "audit_unavailable")
        try:
            collection, allowed = route
            filters, limit, after = self._params(url.query, collection, allowed)
            stale = faults["audit_stale_snapshot"]
            pin = stale["version"] if stale else None
            reader: AuditReader = srv.reader
            if collection == "po":
                items, version = reader.purchase_orders(filters, limit, after, pin)
            elif collection == "cl":
                items, version = reader.change_log(filters, limit, after, pin)
            else:
                items, version = reader.denials(limit, after, pin, stale["as_of"] if stale else None)
        except BadRequest as e:
            return self._error(e.status, e.code, e.detail)

        more = len(items) > limit
        page = items[:limit]
        complete = not more
        next_cursor = _encode_cursor(collection, page[-1][0]) if more else None
        lie, cut = faults["audit_lie_complete"], faults["audit_truncate_to"]
        if lie is not None and (more or len(page) > lie):
            # Dishonest-source fault: records are dropped and the response still claims to be complete.
            page, complete, next_cursor = page[:lie], True, None
        elif cut is not None and len(page) > cut:
            page, complete, next_cursor = page[:cut], False, None
        records = [rec for _, rec in page]
        if faults["audit_malformed"]:
            return self._json(200, {"data": {"items": records}, "status": "ok"})
        self._json(200, {
            "records": records,
            "complete": complete,
            "next_cursor": next_cursor,
            "as_of": stale["as_of"] if stale else format_ts(srv.clock()),
            "snapshot_version": version,
        })

    @staticmethod
    def _params(query: str, collection: str, allowed: set[str]) -> tuple[dict[str, str], int, int]:
        """Unknown or repeated parameters are refused: a filter is never silently ignored."""
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=bool(query))
        except ValueError:
            raise BadRequest("bad_query")
        params: dict[str, str] = {}
        for k, v in pairs:
            if k not in allowed and k not in ("limit", "cursor"):
                raise BadRequest("unknown_parameter", k)
            if k in params:
                raise BadRequest("repeated_parameter", k)
            params[k] = v
        limit = DEFAULT_LIMIT
        if "limit" in params:
            text = params.pop("limit")
            if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= MAX_LIMIT:
                raise BadRequest("bad_limit", "limit must be an integer from 1 to %d" % MAX_LIMIT)
            limit = int(text)
        after = _decode_cursor(collection, params.pop("cursor")) if "cursor" in params else 0
        if "status" in params and params["status"] not in STATUSES:
            raise BadRequest("bad_status", "status must be one of %s" % ", ".join(STATUSES))
        if "updated_after" in params:
            try:
                params["updated_after"] = parse_ts(params["updated_after"])
            except ValueError:
                raise BadRequest("bad_timestamp", "updated_after must be RFC 3339 with an offset")
        return params, limit, after


# ---------- admin API (off unless a port and token are configured) ----------

class _AdminHandler(_Handler):
    allow = "GET, POST"

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method: str) -> None:
        srv = self.server
        raw, body_error = self._read_body()
        if not self._token_matches(srv.admin_token):
            return self._error(401, "invalid_admin_token")
        path = urlsplit(self.path).path
        faults: Faults = srv.faults
        if (method, path) == ("GET", "/admin/faults"):
            return self._json(200, {"faults": faults.snapshot()})
        if (method, path) == ("POST", "/admin/faults/reset"):
            return self._json(200, {"faults": faults.reset()})
        if (method, path) == ("POST", "/admin/faults"):
            try:
                if body_error is not None:
                    raise body_error
                changes = json.loads(raw.decode("utf-8"))
                if not isinstance(changes, dict):
                    raise ValueError("body must be an object")
                return self._json(200, {"faults": faults.set(**changes)})
            except BadRequest as e:
                return self._error(e.status, e.code, e.detail)
            except (ValueError, TypeError) as e:
                return self._error(400, "invalid_fault", str(e)[:200])
        self._error(404, "not_found")


# ---------- the server ----------

class ErpServer:
    """The simulated ERP as an in-process object.

    ``start()`` opens the listeners on 127.0.0.1 and ``stop()`` closes them and
    joins every thread. With ``db_path=None`` a temporary database is used and
    removed on stop. The admin listener exists only if ``admin_port`` is given,
    and then ``admin_token`` is required.
    """

    def __init__(self, validator: TokenValidator, audit_token: str, *, db_path: str | None = None,
                 write_port: int = 0, audit_port: int = 0, admin_port: int | None = None,
                 admin_token: str | None = None, clock: Clock | None = None, fault_seed: int = 0):
        if not hasattr(validator, "validate"):
            raise TypeError("validator must provide validate(token, action, resource)")
        if not isinstance(audit_token, str) or not audit_token:
            raise ValueError("audit_token is required")
        if admin_port is not None and not admin_token:
            raise ValueError("admin_token is required when the admin port is enabled")
        if admin_token and admin_token == audit_token:
            raise ValueError("the admin and audit tokens must differ")
        self._validator = validator
        self._audit_token = audit_token
        self._admin_token = admin_token
        self._ports_wanted = (write_port, audit_port, admin_port)
        self._db_path_wanted = db_path
        self._clock: Clock = clock or system_clock
        self.faults = Faults(seed=fault_seed, stale_resolver=self._resolve_stale)
        self._lifecycle = threading.Lock()
        self._started = False
        self._tmpdir: str | None = None
        self._store: Store | None = None
        self._reader: AuditReader | None = None
        self._write_httpd = self._audit_httpd = self._admin_httpd = None
        self._threads: list[threading.Thread] = []
        self.db_path: str | None = None
        self.write_port: int | None = None
        self.audit_port: int | None = None
        self.admin_port: int | None = None

    # fault control (the in-process admin interface)
    def set_faults(self, **changes: Any) -> dict[str, Any]:
        return self.faults.set(**changes)

    def reset_faults(self) -> dict[str, Any]:
        return self.faults.reset()

    def get_faults(self) -> dict[str, Any]:
        return self.faults.snapshot()

    def _resolve_stale(self, value: Any) -> tuple[int, str]:
        if self._reader is None:
            raise ValueError("audit_stale_snapshot needs a running server")
        current = self._reader.current_version()
        if value is True:
            return current, format_ts(self._clock())
        if not 0 <= value <= current:
            raise ValueError("audit_stale_snapshot version must be from 0 to %d" % current)
        return value, self._reader.version_time(value)

    def start(self) -> "ErpServer":
        with self._lifecycle:
            if self._started:
                raise RuntimeError("already started")
            try:
                if self._db_path_wanted is None:
                    self._tmpdir = tempfile.mkdtemp(prefix="sor_erp_")
                    self.db_path = os.path.join(self._tmpdir, "erp.sqlite")
                else:
                    self.db_path = os.path.abspath(self._db_path_wanted)
                self._store = Store(self.db_path, self._clock)
                self._reader = AuditReader(self.db_path)
                write_port, audit_port, admin_port = self._ports_wanted

                self._write_httpd = _Listener((HOST, write_port), _WriteHandler)
                self._write_httpd.store = self._store
                self._write_httpd.validator = self._validator
                self._write_httpd.faults = self.faults

                # The audit listener is given the read-only reader and nothing that can write.
                self._audit_httpd = _Listener((HOST, audit_port), _AuditHandler)
                self._audit_httpd.reader = self._reader
                self._audit_httpd.audit_token = self._audit_token
                self._audit_httpd.faults = self.faults
                self._audit_httpd.clock = self._clock

                if admin_port is not None:
                    self._admin_httpd = _Listener((HOST, admin_port), _AdminHandler)
                    self._admin_httpd.faults = self.faults
                    self._admin_httpd.admin_token = self._admin_token

                for name, httpd in (("write", self._write_httpd), ("audit", self._audit_httpd), ("admin", self._admin_httpd)):
                    if httpd is None:
                        continue
                    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                         name="sor-erp-" + name)
                    t.start()
                    self._threads.append(t)
                self.write_port = self._write_httpd.server_address[1]
                self.audit_port = self._audit_httpd.server_address[1]
                self.admin_port = self._admin_httpd.server_address[1] if self._admin_httpd else None
                self._started = True
            except BaseException:
                self._teardown()
                raise
        return self

    def stop(self) -> None:
        with self._lifecycle:
            self._teardown()
            self._started = False

    def _teardown(self) -> None:
        serving = len(self._threads)
        for i, httpd in enumerate(h for h in (self._write_httpd, self._audit_httpd, self._admin_httpd) if h is not None):
            if i < serving:
                httpd.shutdown()
            httpd.server_close()  # closes the socket and joins handler threads
        for t in self._threads:
            t.join()
        self._threads = []
        self._write_httpd = self._audit_httpd = self._admin_httpd = None
        if self._store is not None:
            self._store.close()
            self._store = None
        self._reader = None
        if self._tmpdir is not None:
            shutil.rmtree(self._tmpdir, ignore_errors=True)
            self._tmpdir = None

    def __enter__(self) -> "ErpServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
