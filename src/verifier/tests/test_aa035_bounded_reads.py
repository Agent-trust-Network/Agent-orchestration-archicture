"""AA-035 (review 02, R2-07, R2-08, R2-09): honest work must not become `not_establishable`
because the system of record is large or busy, because a worker minted thousands of grants, or
because a body is built to make the depth scan slow. Nothing here may turn into `verified`."""
import time
import unittest

import aa_contracts as aa
from aa_verifier import HttpAuditSource, SourceResult, jsonlimits

from . import helpers as h
from .fnstub import FnStub

NE, WITHIN, OUTSIDE = "not_establishable", "within_authority", "outside_authority"
TOKEN = "audit-token-for-tests"
V100 = {"collection": h.COLL, "match": {"vendor_id": "V-100"}}
V200 = {"collection": h.COLL, "match": {"vendor_id": "V-200"}}


def crits():
    return [
        {"criterion_id": "one", "kind": "count_equals", "source_id": h.SOURCE, "selector": V100, "expected_count": 1},
        {"criterion_id": "submitted", "kind": "field_equals", "source_id": h.SOURCE, "selector": V100,
         "field": "status", "expected": "submitted"},
        {"criterion_id": "none-v200", "kind": "record_absent", "source_id": h.SOURCE, "selector": V200},
        {"criterion_id": "exists-v200", "kind": "record_exists", "source_id": h.SOURCE, "selector": V200},
    ]


def others(n, *, vendor="V-100", when=h.T_BEFORE, grant=h.OTHER_GRANT, task="task-9999", start=100):
    return [h.record(po_id=f"PO-{i:06d}", vendor_id=vendor, stamped_grant_id=grant, stamped_task_id=task,
                     created_at=when, updated_at=when) for i in range(start, start + n)]


def create_allow():
    return h.decision(resource={"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-100",
                                "currency": "EUR", "total_minor": 42000})


def run(records, *, budget=None, crit_list=None, **kw):
    src = h.source(records, max_records=budget)
    kw.setdefault("pep_log", [create_allow()])
    return h.run(src, crits=crit_list or crits(), ctx=h.context(decisions=()), **kw), src


class NarrowReads(unittest.TestCase):
    def test_no_read_asks_for_the_whole_collection(self):
        r, src = run([h.record()])
        self.assertEqual(h.statuses(r), {"one": "verified", "submitted": "verified", "none-v200": "verified",
                                         "exists-v200": "contradicted"})
        self.assertEqual(h.az(r), WITHIN)
        for q in src.calls:
            self.assertTrue(h.GRANT == q.get("stamped_grant_id") or "where" in q or "updated_after" in q, q)

    def test_unbound_criterion_is_read_with_the_selector_as_filter(self):
        c = [{"criterion_id": "any-v200", "kind": "record_exists", "source_id": h.SOURCE,
              "selector": dict(V200, bound_to_grant=False)}]
        r, src = run([h.record()] + others(50), crit_list=c)
        self.assertEqual(h.statuses(r), {"any-v200": "contradicted"})
        self.assertIn({"collection": h.COLL, "where": {"vendor_id": "V-200"}}, src.calls)

    def test_honest_work_with_20000_unrelated_older_orders_of_the_same_vendor(self):
        """R2-07 X02R. The source refuses to hand over more than 5,000 records in one read."""
        r, src = run([h.record()] + others(20_000), budget=5_000)
        self.assertEqual(h.statuses(r), {"one": "verified", "submitted": "verified", "none-v200": "verified",
                                         "exists-v200": "contradicted"})
        self.assertEqual(h.az(r), WITHIN)
        scope = h.by_id(r)["one"].scope
        self.assertIn("other_grant_check=limited to records changed since", scope)
        self.assertTrue(any("older matching records" in s for s in r.report.limits), r.report.limits)
        h.assert_valid_report(self, r)

    def test_an_unlisted_grant_or_an_unstamped_record_inside_the_window_is_still_seen_in_the_limited_check(self):
        hidden = h.record(po_id="PO-000002", stamped_grant_id="grant-hidden")
        r, _ = run([h.record(), hidden] + others(20_000), budget=5_000)
        self.assertEqual(h.reasons(r)["one"], "task_record_under_unknown_grant")
        self.assertNotEqual(h.az(r), WITHIN)
        self.assertIn("task_record_under_unlisted_grant", h.findings(r))
        bare = h.record(po_id="PO-000003")
        del bare["stamped_grant_id"]
        r, _ = run([h.record(), bare] + others(20_000), budget=5_000)
        self.assertEqual(h.reasons(r)["one"], "matching_record_unstamped")

    def test_when_even_the_limited_read_is_over_budget_nothing_is_upgraded(self):
        """6,000 orders of other tasks for the same vendors inside the window."""
        flood = others(6_000, when=h.T_WRITE) + others(6_000, vendor="V-200", when=h.T_WRITE, start=10_000)
        r, _ = run([h.record()] + flood, budget=5_000)
        got = h.by_id(r)
        # about to verify: stays unverified, as before
        self.assertEqual((got["one"].status.value, got["one"].reason_code), (NE, "other_grant_check_incomplete"))
        self.assertEqual((got["none-v200"].status.value, got["none-v200"].reason_code),
                         (NE, "other_grant_check_incomplete"))
        # AA-057: a field criterion now makes the same check before it verifies; over budget, not verified
        self.assertEqual((got["submitted"].status.value, got["submitted"].reason_code),
                         (NE, "other_grant_check_incomplete"))
        self.assertIn("other_grant_check=not performed", got["submitted"].scope)
        # about to contradict: contradicted, and the scope says what was not checked
        self.assertEqual((got["exists-v200"].status.value, got["exists-v200"].reason_code),
                         ("contradicted", "no_matching_record"))
        self.assertIn("other_grant_check=not performed", got["exists-v200"].scope)
        # the authorization conclusion does not depend on other tasks' volume
        self.assertEqual(h.az(r), WITHIN)
        self.assertIn("unlisted_grant_check_not_performed", h.findings(r))
        self.assertTrue(any("unlisted grant" in s for s in r.report.limits), r.report.limits)

    def test_too_few_records_is_contradicted_when_the_other_grant_check_cannot_be_made(self):
        c = [{"criterion_id": "two", "kind": "count_equals", "source_id": h.SOURCE, "selector": V100,
              "expected_count": 2}]
        r, _ = run([h.record()] + others(6_000, when=h.T_WRITE), budget=5_000, crit_list=c)
        got = h.by_id(r)["two"]
        self.assertEqual((got.status.value, got.reason_code), ("contradicted", "count_mismatch"))
        self.assertIn("other_grant_check=not performed", got.scope)

    def test_a_failed_other_grant_read_is_still_not_establishable(self):
        """Only the budget degrades. A read that fails for another reason concludes nothing."""
        def hook(query, result):
            if "stamped_grant_id" not in query:
                return SourceResult([], False, "HTTP 503", None, "fake.fetch")
            return result
        r = h.run(h.source([h.record()], hook=hook), crits=crits(), pep_log=[create_allow()],
                  ctx=h.context(decisions=()))
        self.assertEqual(h.reasons(r)["one"], "other_grant_check_incomplete")
        self.assertEqual(h.reasons(r)["exists-v200"], "other_grant_check_incomplete")
        self.assertIn("write_evidence_incomplete", h.findings(r))

    def test_a_source_that_ignores_the_pushed_down_filter_is_not_believed(self):
        def hook(query, result):
            if "where" in query:
                return SourceResult(list(result.records) + others(1, vendor="V-104"), True, None, result.as_of,
                                    result.method)
            return result
        r = h.run(h.source([h.record()], hook=hook), crits=crits(), pep_log=[create_allow()],
                  ctx=h.context(decisions=()))
        self.assertEqual(h.reasons(r)["one"], "source_filter_violated")
        self.assertEqual(h.reasons(r)["none-v200"], "source_filter_violated")

    def test_matching_record_under_another_grant_is_still_stale(self):
        r, _ = run([h.record()] + others(3, vendor="V-200"))
        self.assertEqual(h.reasons(r)["exists-v200"], "evidence_bound_to_other_grant")


class GrantFlooding(unittest.TestCase):
    def flood(self, n):
        return h.tree() + [h.grant(grant_id=f"grant-self-{i:05d}", delegator=h.WORKER, delegate=h.WORKER,
                                   parent_grant_id=h.GRANT) for i in range(n)]

    def test_fa_two_orders_stay_contradicted_under_10001_self_minted_grants(self):
        """R2-08 G10R. One order was asked for; the worker made two and then flooded its grant tree."""
        two = [h.record(), h.record(po_id="PO-000002")]
        log = [create_allow(), h.decision("dec-2", resource={"type": "purchase_order", "po_id": "PO-000002",
                                                             "vendor_id": "V-100", "currency": "EUR",
                                                             "total_minor": 42000})]
        t0 = time.monotonic()
        r, src = run(two, grants=self.flood(10_001), pep_log=log)
        took = time.monotonic() - t0
        got = h.by_id(r)["one"]
        self.assertEqual((got.status.value, got.reason_code), ("contradicted", "count_mismatch"))
        self.assertEqual(h.az(r), NE)
        self.assertIn("grant_tree_excessive", h.findings(r))
        self.assertTrue(any("10003" in f for f in r.report.authorization.findings))
        self.assertLess(len(r.report.authorization.findings), 50)
        self.assertLess(len(src.calls), 50)
        self.assertLess(len(got.scope), 2_000)
        self.assertLess(took, 20)
        h.assert_valid_report(self, r)

    def test_honest_work_under_an_excessive_tree_is_evaluated_by_the_task_stamp(self):
        r, _ = run([h.record()], grants=self.flood(600))
        self.assertEqual(h.statuses(r), {"one": "verified", "submitted": "verified", "none-v200": "verified",
                                         "exists-v200": "contradicted"})
        self.assertIn("task stamp", h.by_id(r)["one"].scope)
        self.assertEqual(h.az(r), NE)
        self.assertIn("grant_tree_excessive", h.findings(r))

    def test_the_limit_is_configuration(self):
        r, _ = run([h.record()], grants=self.flood(600), config=h.config(max_grant_tree=1_000))
        self.assertNotIn("grant_tree_excessive", h.findings(r))
        self.assertEqual(h.az(r), WITHIN)
        self.assertEqual(h.findings(r), {"grant_self_delegation"})
        self.assertLessEqual(len(r.report.authorization.findings), 21)  # 600 of one kind are summarised

    def test_a_record_of_the_task_under_a_grant_outside_the_excessive_tree_is_not_counted_as_fine(self):
        hidden = h.record(po_id="PO-000002", stamped_grant_id="grant-hidden")
        r, _ = run([h.record(), hidden], grants=self.flood(600))
        self.assertEqual(h.reasons(r)["one"], "task_record_under_unknown_grant")

    def test_fa_a_grant_list_too_large_to_read_keeps_contradicted_and_verifies_nothing(self):
        """The authorization server's answer is over the verifier's limits (R2-08 at any size)."""
        two = [h.record(), h.record(po_id="PO-000002")]
        gs = h.grant_source(h.tree(), mode="over_budget")
        r, _ = run(two, grant_source=gs)
        got = h.by_id(r)
        self.assertEqual((got["one"].status.value, got["one"].reason_code), ("contradicted", "count_mismatch"))
        self.assertEqual((got["exists-v200"].status.value), "contradicted")
        # what would have been verified is not: the grants are not established
        self.assertEqual((got["submitted"].status.value, got["submitted"].reason_code), (NE, "grants_not_established"))
        self.assertEqual((got["none-v200"].status.value, got["none-v200"].reason_code), (NE, "grants_not_established"))
        self.assertEqual(h.az(r), NE)
        self.assertLessEqual({"grants_not_established", "grant_tree_excessive"}, h.findings(r))
        self.assertFalse(any(s == "verified" for s in h.statuses(r).values()))

    def test_a_grant_read_that_fails_for_another_reason_concludes_nothing(self):
        r, _ = run([h.record(), h.record(po_id="PO-000002")], grant_source=h.grant_source(h.tree(), mode="error"))
        self.assertEqual(set(h.reasons(r).values()), {"grants_not_established"})


# ------------------------------------------------------------------ HttpAuditSource: budget and moving snapshots
def rec(i, **over):
    return h.record(po_id=f"PO-{i:06d}", **over)


class ErpStub:
    """Keyset-paged audit endpoint over `records`, with `updated_after`, `vendor_id`,
    `stamped_grant_id`. `on_request(n)` may change the collection between requests; every change
    bumps the snapshot version, as the simulated ERP does."""

    def __init__(self, records, on_request=None):
        self.records = list(records)
        self.version = 7
        self.on_request = on_request
        self.clock = 0

    def write(self, record):
        self.clock += 1
        self.version += 1
        self.records.append(dict(record, updated_at=self.now()))

    def now(self):
        return "2026-11-16T10:00:11.%06dZ" % self.clock

    def __call__(self, path, q, n):
        if self.on_request:
            self.on_request(self, n)
        self.clock += 1
        rows = [(i, r) for i, r in enumerate(self.records)
                if all(r.get(k) == q[k] for k in ("stamped_grant_id", "vendor_id", "po_id", "status") if k in q)
                and ("updated_after" not in q or aa.parse_ts(r["updated_at"]) > aa.parse_ts(q["updated_after"]))]
        after = int(q.get("cursor", "-1"))
        rows = [(i, r) for i, r in rows if i > after]
        limit = int(q.get("limit", "100"))
        page, more = rows[:limit], len(rows) > limit
        return 200, {"records": [r for _, r in page], "complete": not more,
                     "next_cursor": str(page[-1][0]) if more else None, "as_of": self.now(),
                     "snapshot_version": self.version}


def http(stub, **kw):
    kw.setdefault("timeout_s", 2.0)
    return HttpAuditSource(h.SOURCE, stub.base_url, TOKEN, **kw)


BOUND = {"collection": h.COLL, "stamped_grant_id": h.GRANT}


class MovingSnapshots(unittest.TestCase):
    def test_another_tasks_writes_between_pages_do_not_invalidate_a_grant_filtered_read(self):
        """R2-07 X01R. Every request is preceded by a write of another task."""
        erp = ErpStub([rec(i) for i in range(7)],
                      on_request=lambda e, n: e.write(rec(1000 + n, stamped_grant_id=h.OTHER_GRANT)))
        with FnStub(erp) as stub:
            res = http(stub, page_limit=3).fetch(BOUND)
            self.assertIs(res.complete, True, res.error)
            self.assertEqual(sorted(r["po_id"] for r in res.records), [f"PO-{i:06d}" for i in range(7)])
            self.assertFalse(res.snapshot_moved)
            self.assertLess(len(stub.requests), 12)

    def test_writes_under_the_same_grant_between_pages_are_retried_a_bounded_number_of_times(self):
        erp = ErpStub([rec(i) for i in range(7)], on_request=lambda e, n: e.write(rec(1000 + n)))
        with FnStub(erp) as stub:
            res = http(stub, page_limit=3, snapshot_retries=2).fetch(BOUND)
            self.assertIs(res.complete, False)
            self.assertIn("snapshot", res.error)
            self.assertLess(len(stub.requests), 60)

    def test_a_write_under_the_same_grant_during_the_first_attempt_only_is_survived(self):
        erp = ErpStub([rec(i) for i in range(7)], on_request=lambda e, n: e.write(rec(1000)) if n == 2 else None)
        with FnStub(erp) as stub:
            res = http(stub, page_limit=3).fetch(BOUND)
            self.assertIs(res.complete, True, res.error)
            self.assertEqual(len(res.records), 8)
            self.assertEqual(len({r["po_id"] for r in res.records}), 8)

    def test_an_existence_read_accepts_a_moving_snapshot_and_says_so(self):
        erp = ErpStub([rec(i) for i in range(7)], on_request=lambda e, n: e.write(rec(1000 + n)))
        with FnStub(erp) as stub:
            res = http(stub, page_limit=3).fetch({"collection": h.COLL, "where": {"vendor_id": "V-100"},
                                                  "consistency": "monotone"})
            self.assertIs(res.complete, True, res.error)
            self.assertIs(res.snapshot_moved, True)
            self.assertGreaterEqual(len(res.records), 7)

    def test_filters_are_sent_and_unknown_ones_refused(self):
        erp = ErpStub([rec(1), rec(2, vendor_id="V-200")])
        with FnStub(erp) as stub:
            src = http(stub)
            res = src.fetch({"collection": h.COLL, "where": {"vendor_id": "V-200"},
                             "updated_after": "2026-11-16T09:00:00Z"})
            self.assertEqual([r["po_id"] for r in res.records], ["PO-000002"])
            self.assertEqual(stub.requests[-1]["query"], {"vendor_id": "V-200", "limit": "100",
                                                          "updated_after": "2026-11-16T09:00:00Z"})
            n = len(stub.requests)
            for bad in ({"collection": h.COLL, "where": {"total_minor": "1"}},
                        {"collection": h.COLL, "where": {"vendor_id": 7}},
                        {"collection": h.COLL, "updated_after": "yesterday"},
                        {"collection": h.COLL, "consistency": "whatever"}):
                self.assertIs(src.fetch(bad).complete, False)
            self.assertEqual(len(stub.requests), n)
            self.assertLessEqual({"vendor_id", "status", "po_id", "updated_after"}, set(src.pushdown(h.COLL)))

    def test_the_page_budget_is_reported_as_over_budget(self):
        erp = ErpStub([rec(i) for i in range(50)])
        with FnStub(erp) as stub:
            res = http(stub, page_limit=5, max_pages=4).fetch({"collection": h.COLL})
            self.assertIs(res.complete, False)
            self.assertIs(res.over_budget, True)
            self.assertEqual(len(stub.requests), 4)


# ------------------------------------------------------------------ R2-09: the depth scan
class DepthScan(unittest.TestCase):
    def timed(self, data, **kw):
        t0 = time.perf_counter()
        try:
            jsonlimits.parse(data, **kw)
            raised = None
        except ValueError as exc:
            raised = exc
        return time.perf_counter() - t0, raised

    def test_one_megabyte_of_adversarial_text_is_scanned_well_under_a_second(self):
        mb = 1_000_000
        bodies = {
            "unterminated string of escaped quotes": b'{"records":["' + b'\\"' * (mb // 2),
            "escaped backslashes": b'{"records":["' + b"\\\\" * (mb // 2),
            "backslash runs then quotes": b'["' + (b"\\" * 99 + b'"') * (mb // 100),
            "empty strings": b"[" + b'"",' * (mb // 3),
            "open strings one per byte": b'"' * mb,
            "brackets in pairs": b"[]" * (mb // 2),
            "flat array": b"[" + b"1," * (mb // 2) + b"1]",
        }
        for name, body in bodies.items():
            with self.subTest(body=name):
                took, _ = self.timed(body)
                self.assertLess(took, 0.6, f"{name}: {took:.2f}s for {len(body)} bytes")
                t0 = time.perf_counter()
                try:
                    jsonlimits.scan_depth(body)
                except jsonlimits.LimitError:
                    pass
                self.assertLess(time.perf_counter() - t0, 0.5)

    def test_time_grows_linearly(self):
        def cost(n):
            body = b'{"records":["' + b'\\"' * n
            t0 = time.perf_counter()
            jsonlimits.scan_depth(body)
            return time.perf_counter() - t0
        small, large = min(cost(100_000) for _ in range(3)), min(cost(800_000) for _ in range(3))
        self.assertLess(large, 30 * max(small, 0.0005))          # quadratic would be 64 times

    def test_strings_and_escapes_are_understood(self):
        deep = "[" * 40 + "]" * 40
        ok = [
            '{"a": "' + "[" * 100 + '"}',                               # brackets inside a string
            '{"a": "x\\"' + "[" * 100 + '"}',                           # after an escaped quote
            '{"a": "x\\\\", "b": [1]}',                                 # escaped backslash ends the string
            '["\\u005b\\u005b", {"k": "}"}]',
        ]
        for text in ok:
            for data in (text, text.encode()):
                jsonlimits.scan_depth(data)
                jsonlimits.parse(data)
        bad = [deep, '{"a": "x\\\\", "b": ' + deep + "}", '{"a": "\\\\\\\\", "b": ' + deep + "}",
               '["]", ' + deep + "]", '{"k\\"": ' + deep + "}"]
        for text in bad:
            for data in (text, text.encode()):
                with self.assertRaises(jsonlimits.LimitError):
                    jsonlimits.scan_depth(data)
                with self.assertRaises(jsonlimits.LimitError):
                    jsonlimits.parse(data)
        self.assertEqual(jsonlimits.parse('{"a": ["é\\"[", {"b": 1}]}'), {"a": ['é"[', {"b": 1}]})

    def test_the_size_cap_comes_before_the_scan(self):
        body = b'"' * 20_000_000
        took, raised = self.timed(body)
        self.assertIsInstance(raised, jsonlimits.LimitError)
        self.assertIn("larger", str(raised))
        self.assertLess(took, 0.05)
        t0 = time.perf_counter()
        with self.assertRaises(jsonlimits.LimitError):
            jsonlimits.scan_depth(body, max_bytes=1_000_000)
        self.assertLess(time.perf_counter() - t0, 0.05)

    def test_a_60_kb_hostile_answer_does_not_outlast_the_fetch_timeout(self):
        """R2-09 J03: the old scan held the interpreter for seconds, past the engine's timeout."""
        raw = b'{"records":["' + b'\\"' * 30_000
        with FnStub(lambda p, q, n: (200, raw)) as stub:
            src = http(stub)
            t0 = time.monotonic()
            r = h.run(src, config=h.config(fetch_timeout_s=2.0), ctx=h.context(decisions=()),
                      pep_log=[create_allow()])
            took = time.monotonic() - t0
            self.assertLess(took, 2.0)
            self.assertFalse(any(s == "verified" for s in h.statuses(r).values()))


if __name__ == "__main__":
    unittest.main()
