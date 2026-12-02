"""AA-049 (review R5-01, R5-09) and AA-050 (R5-03) at the enforcement point.

  * A bearer value that cannot be a token (over MAX_BEARER_CHARS characters, or a character
    outside RFC 6750 b64token) is refused with 401 before anything else runs: it is never sent to
    the authorization server and is counted as `bearer_refused`.
  * An introspection the authorization server refuses (4xx) is `introspection_refused`; one it
    does not answer (transport failure, 5xx) is `token_not_resolved` and the request waits, in a
    bounded table keyed by the token's SHA-256, for the token to be resolved later: then it moves
    into that task's records and nowhere else.
  * A task's own overflow keeps its earliest and latest records and every record that would fail
    a protocol check (never dropped to make room)."""
import http.client
import unittest

import anyio

from services.erp_mcp import exchange_log as xl
from services.erp_mcp.clients import Refused, Unavailable
from services.erp_mcp.exchange_log import ExchangeLog, ExchangeRecorder
from services.erp_mcp.tests.helpers import MCP_VERSION, PepCase, http_call, mcp_call
from services.erp_mcp.tests.test_aa045_exchange_store import Case, UNATTRIBUTED
from services.erp_mcp.tests.test_mcp_exchanges import META, raw_mcp

import aa_contracts as aa

BIG = b"\xff" * 12_000


def oversized(url: str, value: bytes = BIG) -> int:
    host, port = url.split("://", 1)[1].split("/", 1)[0].split(":")
    c = http.client.HTTPConnection(host, int(port), timeout=10)
    try:
        c.putrequest("POST", "/mcp")
        c.putheader("Authorization", b"Bearer " + value)
        c.putheader("Content-Type", "application/json")
        c.putheader("Content-Length", "1")
        c.endheaders(b"x")
        r = c.getresponse()
        r.read()
        return r.status
    finally:
        c.close()


class BearerShape(Case):
    def authz_events(self) -> int:
        return len(self.tb.authz.core._events)

    def test_fa_one_oversized_bearer_value_is_refused_counted_and_never_introspected(self):
        before = self.authz_events()
        self.assertEqual(oversized(self.tb.mcp_url), 401)
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 1)
        self.assertEqual(self.get(UNATTRIBUTED)["totals"]["by_reason"], {"bearer_refused": 1})
        self.assertEqual(self.authz_events(), before)                  # R5-09: no audit event for it
        self.assertEqual(self.decisions(), [])                         # and no decision: nothing reached a handler

    def test_fa_values_that_cannot_be_tokens(self):
        # (a control character in the header is refused by the HTTP server itself, 400, before any of this)
        for value in (b"a" * (xl.MAX_BEARER_CHARS + 1), b"abc def", b"abc;","été".encode("latin-1"),
                      b"abc=def", b"=abc", b"abc,def", b'abc"'):
            with self.subTest(value=value[:20]):
                self.assertEqual(oversized(self.tb.mcp_url, value), 401)
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 8)
        self.assertEqual(self.get(UNATTRIBUTED)["totals"]["by_reason"], {"bearer_refused": 8})

    def test_a_well_formed_value_still_goes_through(self):
        _, _, token = self.worker()
        self.assertLessEqual(len(token), xl.MAX_BEARER_CHARS)
        self.assertTrue(xl.bearer_well_formed(token))
        for ok in ("abc", "a-b_c.d~e+f/g==", "A" * xl.MAX_BEARER_CHARS):
            self.assertTrue(xl.bearer_well_formed(ok), ok)
        mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-1"})
        status = raw_mcp(self.tb.mcp_url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}},
                         {"Authorization": "Bearer made-up-token", "MCP-Protocol-Version": MCP_VERSION})
        self.assertNotEqual(status, 401)
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 1)
        self.assertEqual(self.get(UNATTRIBUTED)["totals"]["by_reason"], {"unknown_token": 1})

    def test_the_direct_door_does_not_introspect_such_a_value_either(self):
        before = self.authz_events()
        status, out = http_call(self.tb.erp_write_url, "POST", "/purchase-orders", "x" * 5000,
                                {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k",
                                 "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 1}]})
        self.assertIn(status, (401, 403))
        self.assertEqual(self.authz_events(), before)
        self.assertEqual(self.decisions()[-1]["reason_codes"], ["token.malformed"])

    def test_10000_oversized_requests_cost_the_authorization_server_nothing(self):
        before = self.authz_events()
        host, port = self.tb.mcp_url.split("://", 1)[1].split("/", 1)[0].split(":")
        conn = http.client.HTTPConnection(host, int(port), timeout=30)
        try:
            for _ in range(10_000):
                conn.putrequest("POST", "/mcp")
                conn.putheader("Authorization", b"Bearer " + BIG)
                conn.putheader("Content-Length", "1")
                conn.endheaders(b"x")
                r = conn.getresponse()
                r.read()
                self.assertEqual(r.status, 401)
        finally:
            conn.close()
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 10_000, 30)
        self.assertEqual(self.get(UNATTRIBUTED)["totals"]["by_reason"], {"bearer_refused": 10_000})
        self.assertEqual(self.authz_events(), before)

    def test_the_same_made_up_token_is_asked_about_once(self):
        def send():
            raw_mcp(self.tb.mcp_url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}},
                    {"Authorization": "Bearer same-made-up-token", "MCP-Protocol-Version": MCP_VERSION})
        before = self.authz_events()
        send()
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 1)    # the answer is remembered once written
        self.assertEqual(self.authz_events() - before, 1)
        for _ in range(20):
            send()
        self.settle(lambda: self.get(UNATTRIBUTED)["totals"]["total"] >= 21)
        self.assertEqual(self.authz_events() - before, 1)
        self.assertEqual(self.get(UNATTRIBUTED)["totals"]["by_reason"], {"unknown_token": 21})


def _scope(token: str | None) -> dict:
    headers = [(b"content-type", b"application/json")]
    if token is not None:
        headers.append((b"authorization", b"Bearer " + token.encode()))
    return {"type": "http", "method": "POST", "path": "/mcp", "headers": headers}


async def _app(scope, receive, send):
    await receive()
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"{}"})


def _drive(recorder: ExchangeRecorder, token: str | None, body: bytes = b'{"method":"tools/list"}') -> int:
    got = {}

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            got["status"] = message["status"]

    anyio.run(recorder, _scope(token), receive, send)
    return got["status"]


class IntrospectionOutcomes(unittest.TestCase):
    def recorder(self, resolve, **limits):
        log = ExchangeLog("erp-mcp", **limits)
        return log, ExchangeRecorder(_app, log, lambda: aa.parse_ts("2026-11-17T10:00:00Z"),
                                     lambda t: None if t is None else aa.sha256_hex(t.encode())[:8], resolve=resolve)

    def test_fa_a_refused_introspection_is_not_unresolved(self):
        def refuse(token):
            raise Refused("introspect answered 400")
        log, rec = self.recorder(refuse)
        _drive(rec, "well-formed-token")
        self.assertEqual(log.unattributed()["totals"]["by_reason"], {"introspection_refused": 1})

    def test_an_unanswered_introspection_waits_for_the_token_and_joins_only_its_task(self):
        calls = {"n": 0}

        def flaky(token):
            calls["n"] += 1
            raise Unavailable("URLError")
        log, rec = self.recorder(flaky)
        _drive(rec, "tok-of-task-a")
        _drive(rec, "tok-of-task-a")
        _drive(rec, "tok-of-nobody")
        self.assertEqual(log.unattributed()["totals"]["by_reason"], {"token_not_resolved": 3})
        self.assertEqual(log.task_page("task-a", 0, 10)["records"], [])
        # the tool handler of a later request resolves the token (or a later introspection does)
        log.learn(aa.sha256_hex(b"tok-of-task-a"), "task-a", "grant-a", "worker-ts")
        page = log.task_page("task-a", 0, 10)
        self.assertEqual(len(page["records"]), 2)
        self.assertEqual({r["data"]["task_attribution"] for r in page["records"]}, {"introspection_deferred"})
        self.assertEqual({r["data"]["principal_id"] for r in page["records"]}, {"worker-ts"})
        self.assertTrue(page["complete"])
        self.assertEqual(log.task_page("task-b", 0, 10)["records"], [])
        self.assertEqual(log.stats()["pending_tokens"], 1)

    def test_the_waiting_table_is_bounded(self):
        def down(token):
            raise Unavailable("URLError")
        log, rec = self.recorder(down, pending_tokens=4, pending_per_token=2)
        for i in range(10):
            for _ in range(3):
                _drive(rec, "tok-%d" % i)
        s = log.stats()
        self.assertEqual((s["pending_tokens"], s["pending_entries"]), (4, 8))
        self.assertEqual(s["pending_dropped"], 30 - 8)


class OwnOverflow(unittest.TestCase):
    """R5-03: the FIRST 200 were kept; a failing record after them was dropped and the verifier then
    discarded the read whole."""

    def entry(self, i, **over):
        e = {"at": "2026-11-17T10:00:%02dZ" % (i % 60), "task_id": "task-1", "grant_id": "g", "principal_id": "worker-ts",
             "attribution": "grant", "http_method": "POST", "http_status": 200, "protocol_version": MCP_VERSION,
             "protocol_version_body": None, "method": "tools/list", "tool": None, "mcp_method_header": True,
             "mcp_name_header": False, "bearer_presented": True, "token_fp": "0a1b2c3d", "decision_id": None}
        e.update(over)
        return e

    def test_fa_earliest_latest_and_every_failing_record_are_kept(self):
        log = ExchangeLog("erp-mcp", per_task_cap=10)
        for i in range(1, 51):
            over = {}
            if i == 25:
                over = {"protocol_version": "2025-06-18"}                       # answered under another version
            if i == 30:
                over = {"method": "tools/call", "tool": "po_get", "mcp_name_header": False}   # a bare tool call
            if i == 33:
                over = {"principal_id": "rogue"}                                 # somebody else under the task
            if i == 35:
                over = {"http_status": None}
            log.append(self.entry(i, **over))
        page = log.task_page("task-1", 0, 100)
        seqs = [r["data"]["seq"] for r in page["records"]]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(seqs[:5], [1, 2, 3, 4, 5])
        self.assertEqual(seqs[-5:], [46, 47, 48, 49, 50])
        for kept in (25, 30, 33, 35):
            self.assertIn(kept, seqs)
        self.assertFalse(page["complete"])
        self.assertEqual(page["task"]["dropped"], 50 - len(seqs))

    def test_failing_records_are_never_dropped_for_passing_ones_and_are_themselves_bounded(self):
        log = ExchangeLog("erp-mcp", per_task_cap=4)
        for i in range(1, 101):
            log.append(self.entry(i, protocol_version="2025-06-18" if i % 2 else MCP_VERSION))
        page = log.task_page("task-1", 0, 1000)
        failing = [r for r in page["records"] if r["data"]["protocol_version"] != MCP_VERSION]
        self.assertGreaterEqual(len(failing), 4)
        self.assertLessEqual(len(page["records"]), 4 + 4)                          # cap plus at most cap failing


if __name__ == "__main__":
    unittest.main()
