"""SQLite storage for the simulated ERP.

``Store`` owns the only read-write connection and is used by the write listener.
``AuditReader`` opens read-only connections (``mode=ro``) and is the only thing
the audit listener is given.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

from .auth import CallerContext

Clock = Callable[[], datetime]

STATUSES = ("draft", "submitted", "cancelled")
# verb -> (change kind / new status, statuses it may start from)
TRANSITIONS = {"submit": ("submitted", ("draft",)), "cancel": ("cancelled", ("draft", "submitted"))}

SEED_VENDORS = (
    ("V-100", "Acme Industrial Supply", "US"),
    ("V-101", "Borealis Components", "CA"),
    ("V-102", "Cobalt Office Products", "GB"),
    ("V-103", "Delta Fasteners", "DE"),
    ("V-104", "Evergreen Packaging", "US"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vendors (
  vendor_id TEXT PRIMARY KEY, name TEXT NOT NULL, country TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS purchase_orders (
  po_seq INTEGER PRIMARY KEY,
  po_id TEXT NOT NULL UNIQUE,
  vendor_id TEXT NOT NULL REFERENCES vendors(vendor_id),
  currency TEXT NOT NULL,
  total_minor INTEGER NOT NULL CHECK (typeof(total_minor) = 'integer' AND total_minor >= 0),
  lines TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft', 'submitted', 'cancelled')),
  idempotency_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  stamped_grant_id TEXT NOT NULL,
  stamped_task_id TEXT NOT NULL,
  stamped_principal TEXT NOT NULL,
  version INTEGER NOT NULL,
  UNIQUE (stamped_grant_id, idempotency_key));
CREATE TABLE IF NOT EXISTS change_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  po_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('created', 'submitted', 'cancelled')),
  "before" TEXT,
  "after" TEXT NOT NULL,
  stamped_grant_id TEXT NOT NULL,
  stamped_principal TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS change_log_po ON change_log (po_id, seq);
CREATE TABLE IF NOT EXISTS denials (
  denial_id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  reason TEXT NOT NULL,
  action TEXT NOT NULL,
  token_fingerprint TEXT);
CREATE TRIGGER IF NOT EXISTS change_log_no_update BEFORE UPDATE ON change_log
  BEGIN SELECT RAISE(ABORT, 'change_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS change_log_no_delete BEFORE DELETE ON change_log
  BEGIN SELECT RAISE(ABORT, 'change_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS denials_no_update BEFORE UPDATE ON denials
  BEGIN SELECT RAISE(ABORT, 'denials is append-only'); END;
CREATE TRIGGER IF NOT EXISTS denials_no_delete BEFORE DELETE ON denials
  BEGIN SELECT RAISE(ABORT, 'denials is append-only'); END;
"""

PO_COLUMNS = (
    "po_id", "vendor_id", "currency", "total_minor", "lines", "status", "idempotency_key",
    "created_at", "updated_at", "stamped_grant_id", "stamped_task_id", "stamped_principal", "version",
)
_PO_SELECT = "SELECT po_seq, " + ", ".join(PO_COLUMNS) + " FROM purchase_orders"


def system_clock() -> datetime:
    return datetime.now(timezone.utc)


def format_ts(dt: datetime) -> str:
    """RFC 3339 UTC with fixed microsecond precision, so text order equals time order."""
    if dt.tzinfo is None:
        raise ValueError("clock must return a timezone-aware datetime")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_ts(text: str) -> str:
    """Normalise a caller-supplied RFC 3339 timestamp. Raises ValueError if it has no offset."""
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError("timestamp needs a UTC offset")
    return format_ts(dt)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _po_from_row(row: tuple) -> dict[str, Any]:
    rec = dict(zip(PO_COLUMNS, row[1:]))
    rec["lines"] = json.loads(rec["lines"])
    return rec


class StoreError(Exception):
    def __init__(self, code: str, status: int, detail: str = ""):
        super().__init__(code)
        self.code, self.status, self.detail = code, status, detail


class Store:
    """The read-write side. One connection, every operation serialised by one lock."""

    def __init__(self, db_path: str, clock: Clock = system_clock):
        self.db_path = db_path
        self._clock = clock
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None, timeout=10)
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('created_at', ?)", (format_ts(clock()),))
            self._conn.executemany("INSERT OR IGNORE INTO vendors(vendor_id, name, country) VALUES (?, ?, ?)", SEED_VENDORS)
            self._conn.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _get(self, where: str, args: tuple) -> dict[str, Any] | None:
        row = self._conn.execute(_PO_SELECT + " WHERE " + where, args).fetchone()
        return _po_from_row(row) if row else None

    def get_po(self, po_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._get("po_id = ?", (po_id,))

    def _log(self, at: str, kind: str, before: dict | None, after: dict, ctx: CallerContext) -> None:
        self._conn.execute(
            'INSERT INTO change_log(at, po_id, kind, "before", "after", stamped_grant_id, stamped_principal) '
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (at, after["po_id"], kind, None if before is None else canonical(before), canonical(after),
             ctx.grant_id, ctx.principal_id),
        )

    def create_po(self, ctx: CallerContext, vendor_id: str, currency: str, lines: list[dict],
                  total_minor: int, idempotency_key: str) -> tuple[dict[str, Any], bool]:
        """Create an order stamped from ``ctx``. Returns (record, replayed)."""
        if type(total_minor) is not int:
            raise TypeError("total_minor must be an integer number of minor units")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._get("stamped_grant_id = ? AND idempotency_key = ?", (ctx.grant_id, idempotency_key))
                if existing is not None:
                    self._conn.execute("ROLLBACK")
                    same = (existing["vendor_id"], existing["currency"], existing["lines"]) == (vendor_id, currency, lines)
                    if not same:
                        raise StoreError("idempotency_key_reuse", 409,
                                         "this key was already used under this grant for a different request")
                    return existing, True
                if self._conn.execute("SELECT 1 FROM vendors WHERE vendor_id = ?", (vendor_id,)).fetchone() is None:
                    self._conn.execute("ROLLBACK")
                    raise StoreError("unknown_vendor", 400, vendor_id)
                seq = self._conn.execute("SELECT COALESCE(MAX(po_seq), 0) + 1 FROM purchase_orders").fetchone()[0]
                now = format_ts(self._clock())
                rec = {
                    "po_id": "PO-%06d" % seq, "vendor_id": vendor_id, "currency": currency, "total_minor": total_minor,
                    "lines": lines, "status": "draft", "idempotency_key": idempotency_key, "created_at": now,
                    "updated_at": now, "stamped_grant_id": ctx.grant_id, "stamped_task_id": ctx.task_id,
                    "stamped_principal": ctx.principal_id, "version": 1,
                }
                values = [seq] + [canonical(rec[c]) if c == "lines" else rec[c] for c in PO_COLUMNS]
                self._conn.execute(
                    "INSERT INTO purchase_orders(po_seq, %s) VALUES (%s)" % (", ".join(PO_COLUMNS), ", ".join("?" * len(values))),
                    values)
                self._log(now, "created", None, rec, ctx)
                self._conn.execute("COMMIT")
                return rec, False
            except StoreError:
                raise
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def transition(self, ctx: CallerContext, po_id: str, verb: str) -> dict[str, Any]:
        new_status, allowed_from = TRANSITIONS[verb]
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                before = self._get("po_id = ?", (po_id,))
                if before is None:
                    self._conn.execute("ROLLBACK")
                    raise StoreError("not_found", 404, po_id)
                if before["status"] not in allowed_from:
                    self._conn.execute("ROLLBACK")
                    raise StoreError("invalid_transition", 409, "%s -> %s" % (before["status"], new_status))
                now = format_ts(self._clock())
                after = dict(before, status=new_status, updated_at=now, version=before["version"] + 1)
                self._conn.execute(
                    "UPDATE purchase_orders SET status = ?, updated_at = ?, version = ? WHERE po_id = ? AND version = ?",
                    (new_status, now, after["version"], po_id, before["version"]))
                self._log(now, new_status, before, after, ctx)
                self._conn.execute("COMMIT")
                return after
            except StoreError:
                raise
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def record_denial(self, reason: str, action: str, token_fingerprint: str | None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO denials(at, reason, action, token_fingerprint) VALUES (?, ?, ?, ?)",
                (format_ts(self._clock()), reason, action, token_fingerprint))


class AuditReader:
    """The read-only side. Every call opens its own ``mode=ro`` connection and reads in one transaction.

    Each query returns ``(items, snapshot_version)`` where items is a list of
    ``(key, record)`` in key order, holding up to ``limit + 1`` entries so the
    caller can tell whether more remain. ``pin`` (a version number) serves the
    state as it was at that change-log sequence number.
    """

    def __init__(self, db_path: str):
        self._uri = "file:" + quote(db_path) + "?mode=ro"

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._uri, uri=True, isolation_level=None, timeout=10)
        conn.execute("PRAGMA query_only = ON")
        return conn

    def _read(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            return fn(conn)
        finally:
            conn.close()

    @staticmethod
    def _version(conn: sqlite3.Connection) -> int:
        return conn.execute("SELECT COALESCE(MAX(seq), 0) FROM change_log").fetchone()[0]

    def current_version(self) -> int:
        return self._read(self._version)

    def version_time(self, version: int) -> str:
        """When the given version came into being (the database's creation time for version 0)."""
        def fn(conn):
            if version == 0:
                return conn.execute("SELECT value FROM meta WHERE key = 'created_at'").fetchone()[0]
            row = conn.execute("SELECT at FROM change_log WHERE seq = ?", (version,)).fetchone()
            if row is None:
                raise ValueError("no such version: %d" % version)
            return row[0]
        return self._read(fn)

    def purchase_orders(self, filters: dict[str, str], limit: int, after: int, pin: int | None = None):
        def live(conn):
            where, args = ["po_seq > ?"], [after]
            for col in ("stamped_grant_id", "vendor_id", "status", "po_id"):
                if col in filters:
                    where.append(col + " = ?")
                    args.append(filters[col])
            if "updated_after" in filters:
                where.append("updated_at > ?")
                args.append(filters["updated_after"])
            rows = conn.execute(_PO_SELECT + " WHERE " + " AND ".join(where) + " ORDER BY po_seq LIMIT ?",
                                args + [limit + 1]).fetchall()
            return [(r[0], _po_from_row(r)) for r in rows], self._version(conn)

        def pinned(conn):
            rows = conn.execute(
                'SELECT c."after" FROM change_log c WHERE c.seq = '
                "(SELECT MAX(seq) FROM change_log WHERE po_id = c.po_id AND seq <= ?)", (pin,)).fetchall()
            items = []
            for (text,) in rows:
                rec = json.loads(text)
                key = int(rec["po_id"].split("-")[1])
                if key <= after:
                    continue
                if any(rec[c] != filters[c] for c in ("stamped_grant_id", "vendor_id", "status", "po_id") if c in filters):
                    continue
                if "updated_after" in filters and not rec["updated_at"] > filters["updated_after"]:
                    continue
                items.append((key, rec))
            items.sort(key=lambda kv: kv[0])
            return items[: limit + 1], pin

        return self._read(live if pin is None else pinned)

    def change_log(self, filters: dict[str, str], limit: int, after: int, pin: int | None = None):
        def fn(conn):
            where, args = ["seq > ?"], [after]
            for col in ("po_id", "stamped_grant_id"):
                if col in filters:
                    where.append(col + " = ?")
                    args.append(filters[col])
            if pin is not None:
                where.append("seq <= ?")
                args.append(pin)
            rows = conn.execute(
                'SELECT seq, at, po_id, kind, "before", "after", stamped_grant_id, stamped_principal FROM change_log WHERE '
                + " AND ".join(where) + " ORDER BY seq LIMIT ?", args + [limit + 1]).fetchall()
            items = [(r[0], {
                "seq": r[0], "at": r[1], "po_id": r[2], "kind": r[3],
                "before": None if r[4] is None else json.loads(r[4]), "after": json.loads(r[5]),
                "stamped_grant_id": r[6], "stamped_principal": r[7]}) for r in rows]
            return items, (self._version(conn) if pin is None else pin)
        return self._read(fn)

    def denials(self, limit: int, after: int, pin: int | None = None, pin_as_of: str | None = None):
        def fn(conn):
            where, args = ["denial_id > ?"], [after]
            if pin is not None:
                where.append("at <= ?")
                args.append(pin_as_of)
            rows = conn.execute(
                "SELECT denial_id, at, reason, action, token_fingerprint FROM denials WHERE "
                + " AND ".join(where) + " ORDER BY denial_id LIMIT ?", args + [limit + 1]).fetchall()
            items = [(r[0], {"denial_id": r[0], "at": r[1], "reason": r[2], "action": r[3], "token_fingerprint": r[4]})
                     for r in rows]
            return items, (self._version(conn) if pin is None else pin)
        return self._read(fn)
