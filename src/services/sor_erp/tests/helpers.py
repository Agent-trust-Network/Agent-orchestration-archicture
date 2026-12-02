"""Shared test helpers for the simulated ERP. Standard library only."""
import http.client
import json
import threading
import unittest
from datetime import datetime, timedelta, timezone

WRITER_A = "tok-writer-a"
WRITER_B = "tok-writer-b"
READ_ONLY = "tok-read-only"
AUDIT = "audit-token-for-tests"
ADMIN = "admin-token-for-tests"
ALL_ACTIONS = ["po.create", "po.submit", "po.cancel", "po.read"]

TOKENS = {
    WRITER_A: {"principal_id": "agent:worker-a", "grant_id": "G-A", "task_id": "T-A", "actions": ALL_ACTIONS},
    WRITER_B: {"principal_id": "agent:worker-b", "grant_id": "G-B", "task_id": "T-B", "actions": ALL_ACTIONS},
    READ_ONLY: {"principal_id": "agent:reader", "grant_id": "G-R", "task_id": "T-R", "actions": ["po.read"]},
}


class FakeClock:
    """Deterministic clock: every reading is one second after the previous one."""

    def __init__(self):
        self._now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self._lock = threading.Lock()

    def __call__(self):
        with self._lock:
            self._now += timedelta(seconds=1)
            return self._now


def call(port, method, path, token=None, body=None, headers=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = "Bearer " + token
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        payload = resp.read()
        status = resp.status
    finally:
        conn.close()
    try:
        parsed = json.loads(payload) if payload else None
    except ValueError:
        parsed = payload
    return status, parsed


def po_body(key="k-1", vendor="V-100", **over):
    body = {
        "vendor_id": vendor,
        "currency": "USD",
        "idempotency_key": key,
        "lines": [
            {"sku": "WIDGET", "qty": 2, "unit_price_minor": 1250},
            {"sku": "BOLT", "qty": 10, "unit_price_minor": 5},
        ],
    }
    body.update(over)
    return body


PO_TOTAL = 2 * 1250 + 10 * 5


class ErpTestCase(unittest.TestCase):
    server_kwargs = {}

    def setUp(self):
        from services.sor_erp import ErpServer, StaticTokenValidator

        self.clock = FakeClock()
        self.srv = ErpServer(
            validator=StaticTokenValidator(TOKENS),
            audit_token=AUDIT,
            clock=self.clock,
            **self.server_kwargs,
        )
        self.srv.start()
        self.addCleanup(self.srv.stop)

    def write(self, method, path, token=WRITER_A, body=None, **kw):
        return call(self.srv.write_port, method, path, token, body, **kw)

    def create(self, key="k-1", token=WRITER_A, **over):
        status, out = self.write("POST", "/purchase-orders", token, po_body(key, **over))
        self.assertIn(status, (200, 201), out)
        return out["purchase_order"]

    def audit(self, path, token=AUDIT):
        return call(self.srv.audit_port, "GET", path, token)

    def audit_all(self, path):
        """Follow cursors to the end; return (records, list of complete flags)."""
        records, flags, cursor = [], [], None
        sep = "&" if "?" in path else "?"
        while True:
            url = path + (sep + "cursor=" + cursor if cursor else "")
            status, out = self.audit(url)
            self.assertEqual(status, 200, out)
            records.extend(out["records"])
            flags.append(out["complete"])
            cursor = out["next_cursor"]
            if cursor is None:
                return records, flags

    def count_orders(self):
        return len(self.audit_all("/audit/purchase-orders")[0])

    def denials(self):
        return self.audit_all("/audit/denials")[0]
