import socket
import unittest

from aa_verifier import EngineConfig, HttpAuditSource, IntentRegistry, SourceResult, VerificationEngine
from aa_verifier import reason_codes as rc

from . import helpers as h
from .stub_server import TOKEN, StubAudit

Q = {"collection": h.COLL, "stamped_grant_id": h.GRANT}


def recs(n):
    return [h.record(po_id=f"PO-{i:06d}") for i in range(1, n + 1)]


def make(stub, **kw):
    kw.setdefault("timeout_s", 2.0)
    return HttpAuditSource(h.SOURCE, stub.base_url, TOKEN, **kw)


class HttpAuditSourceTests(unittest.TestCase):
    def test_single_page(self):
        with StubAudit(recs(2)) as stub:
            res = make(stub).fetch(Q)
            self.assertIsInstance(res, SourceResult)
            self.assertIs(res.complete, True)
            self.assertIsNone(res.error)
            self.assertEqual(len(res.records), 2)
            self.assertEqual(res.as_of, h.T_AS_OF)
            req = stub.requests[0]
            self.assertEqual(req["path"], "/audit/purchase-orders")
            self.assertEqual(req["authorization"], f"Bearer {TOKEN}")
            self.assertEqual(req["query"], {"stamped_grant_id": h.GRANT, "limit": "100"})

    def test_follows_cursors_until_complete(self):
        with StubAudit(recs(7)) as stub:
            res = make(stub, page_limit=3).fetch(Q)
            self.assertIs(res.complete, True)
            self.assertEqual([r["po_id"] for r in res.records], [f"PO-{i:06d}" for i in range(1, 8)])
            self.assertEqual([r["query"].get("cursor") for r in stub.requests], [None, "3", "6"])

    def test_unfiltered_query_sends_no_grant_filter(self):
        with StubAudit(recs(1) + [h.record(stamped_grant_id=h.OTHER_GRANT)]) as stub:
            res = make(stub).fetch({"collection": h.COLL})
            self.assertEqual(len(res.records), 2)
            self.assertNotIn("stamped_grant_id", stub.requests[0]["query"])

    def test_every_failure_is_incomplete_with_an_error_and_never_raises(self):
        behaviours = ["http_500", "http_503", "redirect", "not_json", "truncated_json", "wrong_shape",
                      "top_level_list", "slow", "missing_as_of", "missing_complete", "missing_next_cursor",
                      "missing_snapshot_version", "complete_string", "records_object", "record_not_object",
                      "truncated_no_cursor", "complete_with_cursor", "cursor_loop", "endless", "page_over_limit",
                      "snapshot_changes", "fail_second_page", "bad_as_of", "nan", "duplicate_keys", "huge"]
        for b in behaviours:
            with self.subTest(behaviour=b), StubAudit(recs(5), behaviour=b) as stub:
                # updated_after=False: a source that cannot be asked whether the read's records
                # changed (AA-035), so a snapshot that moves between pages stays a failed read
                res = make(stub, page_limit=2, max_pages=4, timeout_s=0.5, max_response_bytes=1_000_000,
                           updated_after=False).fetch(Q)
                self.assertIsInstance(res, SourceResult)
                self.assertIs(res.complete, False)
                self.assertIsInstance(res.error, str)
                self.assertTrue(res.error)
                self.assertNotIn(TOKEN, res.error)

    def test_snapshot_version_moves_but_no_record_of_the_read_changed(self):
        """AA-035: the version is global; a move between pages with no change to the records this
        read is about is not a failure, and the extra question is asked with the read's own filter."""
        with StubAudit(recs(5), behaviour="snapshot_changes") as stub:
            res = make(stub, page_limit=2).fetch(Q)
            self.assertIs(res.complete, True, res.error)
            self.assertEqual(len(res.records), 5)
            probe = stub.requests[-1]["query"]
            self.assertEqual((probe["stamped_grant_id"], probe["limit"]), (h.GRANT, "1"))
            self.assertIn("updated_after", probe)

    def test_page_limit_reached_is_incomplete(self):
        with StubAudit(recs(9)) as stub:
            res = make(stub, page_limit=2, max_pages=3).fetch(Q)
            self.assertIs(res.complete, False)
            self.assertIn("page", res.error)
            self.assertEqual(len(stub.requests), 3)

    def test_wrong_token_is_incomplete(self):
        with StubAudit(recs(1)) as stub:
            res = HttpAuditSource(h.SOURCE, stub.base_url, "wrong", timeout_s=1.0).fetch(Q)
            self.assertIs(res.complete, False)
            self.assertIn("401", res.error)

    def test_connection_refused_is_incomplete(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        res = HttpAuditSource(h.SOURCE, f"http://127.0.0.1:{port}", TOKEN, timeout_s=0.5).fetch(Q)
        self.assertIs(res.complete, False)
        self.assertTrue(res.error)

    def test_bad_queries_are_refused_not_ignored(self):
        with StubAudit(recs(1)) as stub:
            src = make(stub)
            for q in ({"collection": "invoices"}, {}, {"collection": h.COLL, "vendor_id": "V-100"},
                      {"collection": h.COLL, "stamped_grant_id": 5}, {"collection": h.COLL, "stamped_grant_id": ""},
                      None, "purchase_orders"):
                with self.subTest(query=q):
                    res = src.fetch(q)
                    self.assertIs(res.complete, False)
                    self.assertTrue(res.error)
            self.assertEqual(stub.requests, [])

    def test_constructor_refuses_non_loopback_and_bad_urls(self):
        for url in ("http://example.com", "https://10.0.0.5:8080", "ftp://127.0.0.1", "127.0.0.1:80",
                    "http://127.0.0.1:1/?x=1", "http://user:pw@127.0.0.1:1"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    HttpAuditSource(h.SOURCE, url, TOKEN)
        with self.assertRaises(ValueError):
            HttpAuditSource(h.SOURCE, "http://127.0.0.1:1", "")
        HttpAuditSource(h.SOURCE, "http://localhost:1", TOKEN)
        HttpAuditSource(h.SOURCE, "http://[::1]:1", TOKEN)

    def test_repr_does_not_leak_the_token(self):
        src = HttpAuditSource(h.SOURCE, "http://127.0.0.1:1", TOKEN)
        self.assertNotIn(TOKEN, repr(src))
        self.assertNotIn(TOKEN, str(vars(src).keys()))


class HttpEndToEnd(unittest.TestCase):
    def run_engine(self, stub, **src_kw):
        reg = IntentRegistry()
        reg.register(h.intent())
        eng = VerificationEngine(reg, [make(stub, **src_kw)], grant_source=h.grant_source(),
                                 decision_sources=[h.decision_source()], config=h.config(fetch_timeout_s=3.0))
        return eng.verify(h.context())

    def test_happy_path_over_http(self):
        with StubAudit([h.record()]) as stub:
            result = self.run_engine(stub)
            h.assert_valid_report(self, result)
            self.assertEqual(set(h.statuses(result).values()), {"verified"})
            self.assertEqual(result.report.authorization.conclusion.value, "within_authority")
            # the grants, the decision log by task and by grant, the task's own records, the two
            # other-grant checks (status=cancelled, vendor_id=V-100), the unlisted-grant check, and
            # the grants once more after all of those (AA-042)
            self.assertEqual([e.retrieval.method for e in result.evidence],
                             ["fake.audit_grants", "fake.audit_decisions", "fake.audit_decisions"]
                             + ["GET /audit/purchase-orders"] * 4 + ["fake.audit_grants", "fake.audit_events"])
            self.assertFalse(any(r["query"].keys() <= {"limit", "cursor"} for r in stub.requests),
                             "no request may ask for the whole collection")

    def test_fa_every_http_fault_yields_no_verified_and_no_contradicted(self):
        for b in ("http_503", "not_json", "wrong_shape", "truncated_no_cursor", "slow", "fail_second_page",
                  "missing_as_of", "endless", "redirect"):
            with self.subTest(behaviour=b), StubAudit([h.record(), h.record(po_id="PO-2", status="cancelled",
                                                                           vendor_id="V-7")], behaviour=b) as stub:
                result = self.run_engine(stub, page_limit=1, max_pages=3, timeout_s=0.5)
                h.assert_valid_report(self, result)
                self.assertEqual(set(h.statuses(result).values()), {"not_establishable"}, h.reasons(result))
                self.assertEqual(result.report.authorization.conclusion.value, "not_establishable")

    def test_fa_paginated_cancelled_record_on_page_two_is_seen(self):
        """SEC-03 A3: the contradicting record sits on a later page; pagination must reach it."""
        records = [h.record(po_id=f"PO-{i}", vendor_id="V-7", status="draft") for i in range(4)]
        records += [h.record(), h.record(po_id="PO-X", vendor_id="V-7", status="cancelled")]
        with StubAudit(records) as stub:
            result = self.run_engine(stub, page_limit=2)
            self.assertEqual(h.statuses(result)["record_absent"], "contradicted")
            self.assertEqual(h.statuses(result)["record_exists"], "verified")

    def test_fa_server_ignoring_the_grant_filter(self):
        with StubAudit([h.record(stamped_grant_id=h.OTHER_GRANT)], behaviour="ignores_filter") as stub:    # noqa
            result = self.run_engine(stub)
            self.assertEqual(set(h.reasons(result).values()), {rc.SOURCE_FILTER_VIOLATED})

    def test_stale_snapshot_over_http(self):
        with StubAudit([h.record()], as_of=h.T_NOT_BEFORE) as stub:
            result = self.run_engine(stub)
            self.assertEqual(set(h.reasons(result).values()), {rc.SNAPSHOT_PREDATES_TASK_ACTIVITY})


if __name__ == "__main__":
    unittest.main()
