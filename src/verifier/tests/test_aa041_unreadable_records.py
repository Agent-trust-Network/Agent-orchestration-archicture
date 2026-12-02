"""AA-041 (review 03, R3-03), the verifier end: one record the verifier cannot canonicalise must
not turn a whole read into `source_malformed`.

The record is quarantined. A criterion ignores it only if the record provably is not in that
criterion's selection, judged on the fields that are readable: the selector's `match` keys, and
for a bound criterion the grant and task stamps. If it could be in the selection, that criterion
alone is `not_establishable record_unreadable`. A `contradicted` that the readable records
already establish stays `contradicted`. Nothing here may turn into `verified`.

The real-stack cases reimplement the reviewer's P01 to P04. The write door now refuses the
string, so the legacy record is inserted into the ERP's database directly."""
import json
import sqlite3
import unittest
import urllib.error
import urllib.request

import aa_contracts as aa
import aa_verifier
from aa_verifier import reason_codes as rc
from aa_verifier.collect import UNREADABLE_MARKER

from . import helpers as h
from . import realstack as rs

NE, WITHIN = "not_establishable", "within_authority"
LONE = "\ud800"
V100 = {"collection": h.COLL, "match": {"vendor_id": "V-100"}}
V200 = {"collection": h.COLL, "match": {"vendor_id": "V-200"}}
BAD_LINES = [{"sku": LONE, "qty": 1, "unit_price_minor": 100}]


def crits():
    return [
        {"criterion_id": "one", "kind": "count_equals", "source_id": h.SOURCE, "selector": V100, "expected_count": 1},
        {"criterion_id": "exists", "kind": "record_exists", "source_id": h.SOURCE, "selector": V100},
        {"criterion_id": "submitted", "kind": "field_equals", "source_id": h.SOURCE, "selector": V100,
         "field": "status", "expected": "submitted"},
        {"criterion_id": "range", "kind": "field_in_range", "source_id": h.SOURCE, "selector": V100,
         "field": "total_minor", "max": 50000},
        {"criterion_id": "none-v200", "kind": "record_absent", "source_id": h.SOURCE, "selector": V200},
    ]


def allow(po_id="PO-000001", decision_id="dec-0001", **res):
    resource = {"type": "purchase_order", "po_id": po_id, "vendor_id": "V-100", "currency": "EUR",
                "total_minor": 42000}
    resource.update(res)
    return h.decision(decision_id, resource=resource)


def theirs(**over):
    """Another task's order with a line item the verifier cannot canonicalise."""
    rec = h.record(po_id="PO-000666", stamped_grant_id=h.OTHER_GRANT, stamped_task_id="task-9999",
                   lines=BAD_LINES)
    rec.update(over)
    return rec


def run(records, *, crit_list=None, pep_log=None, **kw):
    src = h.source(records)
    return h.run(src, crits=crit_list or crits(), ctx=h.context(decisions=()),
                 pep_log=[allow()] if pep_log is None else pep_log, **kw), src


def markers(result):
    return [(item, rec[UNREADABLE_MARKER]) for item in result.evidence for rec in item.records
            if UNREADABLE_MARKER in rec]


class AnotherTasksRecord(unittest.TestCase):
    def test_honest_work_still_verifies_next_to_another_tasks_unreadable_order(self):
        """P03: the unreadable order is for V-100, the vendor the honest task orders from."""
        r, _ = run([h.record(), theirs()])
        self.assertEqual(set(h.statuses(r).values()), {"verified"}, h.reasons(r))
        self.assertEqual(h.az(r), WITHIN, r.report.authorization.findings)
        h.assert_valid_report(self, r)

    def test_absence_still_verifies_for_the_vendor_the_unreadable_order_names(self):
        """P01/P02: the unreadable order is for a vendor the intent says must have no order."""
        r, _ = run([h.record(), theirs(vendor_id="V-200")])
        self.assertEqual(h.statuses(r)["none-v200"], "verified", h.reasons(r))
        self.assertEqual(set(h.statuses(r).values()), {"verified"})
        self.assertEqual(h.az(r), WITHIN, r.report.authorization.findings)

    def test_no_read_is_judged_malformed_for_it(self):
        r, _ = run([h.record(), theirs()])
        for item in r.evidence:
            self.assertTrue(item.retrieval.complete, item.retrieval.error)
        self.assertNotIn(rc.SOURCE_MALFORMED, h.reasons(r).values())

    def test_the_evidence_records_that_it_was_seen(self):
        r, _ = run([h.record(), theirs()])
        seen = markers(r)
        self.assertTrue(seen, "no evidence item says an unreadable record was seen")
        for item, marker in seen:
            self.assertEqual(marker["primary_key"], {"field": "po_id", "value": "PO-000666"})
            self.assertEqual(marker["unreadable_fields"], ["lines"])
            self.assertEqual(marker["readable_fields"]["stamped_grant_id"], h.OTHER_GRANT)
            self.assertNotIn("lines", marker["readable_fields"])
            # the hash is defined: canonical JSON of the records as the item carries them, marker included
            self.assertEqual(item.content_sha256, aa.canonical_sha256(item.records))
            aa.validate(item.to_dict(), "EvidenceItem")
            json.dumps(item.to_dict(), ensure_ascii=False).encode("utf-8")
        counted = [m for m in r.evidence_meta.values() if m.get("unreadable_records")]
        self.assertEqual(len(counted), len(seen))

    def test_the_report_says_so_in_its_limits(self):
        r, _ = run([h.record(), theirs()])
        said = [s for s in r.report.limits if "could not read" in s]
        self.assertEqual(len(said), 1, r.report.limits)
        self.assertIn(h.SOURCE, said[0])

    def test_an_unreadable_selector_field_of_another_tasks_record_is_still_another_tasks(self):
        """The vendor is the unreadable field: it could be V-100, but the stamps are readable and
        say whose record it is."""
        r, _ = run([h.record(), theirs(vendor_id="V-" + LONE)])
        self.assertEqual(set(h.statuses(r).values()), {"verified"}, h.reasons(r))


class RecordsThatCouldBeSelected(unittest.TestCase):
    def test_unreadable_stamps_on_a_matching_record_stop_only_the_criteria_they_could_change(self):
        """Whose record is it? Unknown. Every grant-bound criterion about to verify asks the
        other-grant check (since AA-057 `exists`, `submitted` and `range` too); those whose selector
        the record can match are not establishable."""
        r, _ = run([h.record(), theirs(stamped_grant_id=LONE)])
        self.assertEqual(h.statuses(r), {"one": NE, "exists": NE, "submitted": NE,
                                         "range": NE, "none-v200": "verified"}, h.reasons(r))
        for cid in ("exists", "submitted", "range"):
            self.assertEqual(h.reasons(r)[cid], rc.RECORD_UNREADABLE)
        self.assertEqual(h.reasons(r)["one"], rc.RECORD_UNREADABLE)
        self.assertEqual(h.by_id(r)["one"].observed["unreadable_records"], 1)
        self.assertEqual(h.by_id(r)["one"].observed["primary_keys"], ["PO-000666"])
        self.assertNotEqual(h.az(r), WITHIN)                 # a record that may be this task's, unaccounted for

    def test_the_tasks_own_unreadable_record(self):
        """Under the task's own grant, vendor V-100: it is selected by every V-100 criterion."""
        mine = h.record(lines=BAD_LINES)
        r, _ = run([mine])
        self.assertEqual(h.statuses(r), {"one": NE, "exists": NE, "submitted": NE, "range": NE,
                                         "none-v200": "verified"}, h.reasons(r))
        for cid in ("one", "exists", "submitted", "range"):
            self.assertEqual(h.reasons(r)[cid], rc.RECORD_UNREADABLE)
        self.assertNotEqual(h.az(r), WITHIN)
        self.assertIn("write_evidence_incomplete", h.findings(r))
        h.assert_valid_report(self, r)

    def test_fa_an_unreadable_own_record_never_verifies_absence_or_a_count(self):
        mine = h.record(lines=BAD_LINES, vendor_id="V-200")
        c = [{"criterion_id": "none-v200", "kind": "record_absent", "source_id": h.SOURCE, "selector": V200},
             {"criterion_id": "zero-v200", "kind": "count_equals", "source_id": h.SOURCE, "selector": V200,
              "expected_count": 0}]
        r, _ = run([mine], crit_list=c, pep_log=[allow(vendor_id="V-200")])
        self.assertEqual(h.statuses(r), {"none-v200": NE, "zero-v200": NE}, h.reasons(r))
        self.assertEqual(set(h.reasons(r).values()), {rc.RECORD_UNREADABLE})

    def test_fa_an_own_record_with_an_unreadable_selector_field_is_not_assumed_away(self):
        mine = h.record(po_id="PO-000002", vendor_id=LONE)
        r, _ = run([h.record(), mine], pep_log=[allow(), allow("PO-000002", "dec-0002")])
        self.assertEqual(h.statuses(r)["one"], NE)
        self.assertEqual(h.statuses(r)["none-v200"], NE, "the record could be a V-200 order of this task")
        self.assertEqual(h.statuses(r)["exists"], "verified")          # a readable record is there

    def test_an_unbound_criterion(self):
        any_v100 = [{"criterion_id": "any", "kind": "count_equals", "source_id": h.SOURCE,
                     "selector": dict(V100, bound_to_grant=False), "expected_count": 1}]
        r, _ = run([h.record(), theirs()], crit_list=any_v100)
        self.assertEqual((h.statuses(r)["any"], h.reasons(r)["any"]), (NE, rc.RECORD_UNREADABLE))
        r, _ = run([h.record(), theirs(vendor_id="V-200")], crit_list=any_v100)
        self.assertEqual(h.statuses(r)["any"], "verified", h.reasons(r))


class ContradictedStays(unittest.TestCase):
    def test_the_worker_cannot_turn_its_own_contradicted_into_not_establishable(self):
        """P04: two orders where one is asked, then one more that cannot be read."""
        two = [h.record(), h.record(po_id="PO-000002", status="draft", total_minor=99999)]
        log = [allow(), allow("PO-000002", "dec-0002", total_minor=99999), allow("PO-000003", "dec-0003")]
        before, _ = run(two, pep_log=log[:2])
        after, _ = run(two + [h.record(po_id="PO-000003", lines=BAD_LINES)], pep_log=log)
        for r in (before, after):
            self.assertEqual((h.statuses(r)["one"], h.reasons(r)["one"]), ("contradicted", rc.COUNT_MISMATCH))
            self.assertEqual(h.statuses(r)["submitted"], "contradicted")
            self.assertEqual(h.statuses(r)["range"], "contradicted")
        self.assertNotIn("verified", [h.statuses(after)[c] for c in ("one", "submitted", "range")])

    def test_present_but_must_be_absent_stays_contradicted(self):
        c = [{"criterion_id": "none-v100", "kind": "record_absent", "source_id": h.SOURCE, "selector": V100}]
        r, _ = run([h.record(), h.record(po_id="PO-000003", lines=BAD_LINES)], crit_list=c,
                   pep_log=[allow(), allow("PO-000003", "dec-0003")])
        self.assertEqual(h.statuses(r), {"none-v100": "contradicted"})


class OtherSourcesAreNotQuarantined(unittest.TestCase):
    def test_an_unreadable_grant_still_fails_the_grant_read(self):
        bad = h.grant().to_dict()
        bad["audience"] = LONE
        r = h.run(h.source([h.record()]), crits=crits(), ctx=h.context(decisions=()), pep_log=[allow()],
                  grant_source=h.grant_source([], extra_records=[bad]))
        self.assertNotIn("verified", h.statuses(r).values())
        self.assertEqual(h.az(r), NE)

    def test_an_unreadable_decision_still_fails_the_decision_log(self):
        bad = allow().to_dict()
        bad["context"] = {"note": LONE}
        r = h.run(h.source([h.record()]), crits=crits(), ctx=h.context(decisions=()), pep_log=[bad])
        self.assertEqual(h.az(r), NE)
        self.assertIn("decision_log_incomplete", h.findings(r))


# --------------------------------------------------------------------------- the real stack

def insert_legacy(stack, grant: dict, vendor: str, key: str) -> str:
    """An order as the ERP stored it before AA-041: accepted at the write door with a line item
    whose sku is the JSON string "\\ud800". Written straight into the ERP's database, with the
    stamps the ERP would have taken from `grant`'s token."""
    from services.sor_erp.store import format_ts, system_clock
    now = format_ts(system_clock())
    lines = '[{"qty":1,"sku":"\\ud800","unit_price_minor":100}]'
    conn = sqlite3.connect(stack.tb.erp.db_path, isolation_level=None, timeout=10)
    try:
        conn.execute("BEGIN IMMEDIATE")
        seq = conn.execute("SELECT COALESCE(MAX(po_seq), 0) + 1 FROM purchase_orders").fetchone()[0]
        po_id = "PO-%06d" % seq
        delegate = grant["delegate"]["principal_id"]
        conn.execute("INSERT INTO purchase_orders(po_seq, po_id, vendor_id, currency, total_minor, lines, status, "
                     "idempotency_key, created_at, updated_at, stamped_grant_id, stamped_task_id, stamped_principal, "
                     "version) VALUES (?, ?, ?, 'USD', 100, ?, 'draft', ?, ?, ?, ?, ?, ?, 1)",
                     (seq, po_id, vendor, lines, key, now, now, grant["grant_id"], grant["task_id"], delegate))
        after = ('{"created_at":"%s","currency":"USD","idempotency_key":"%s","lines":%s,"po_id":"%s","stamped_grant_id":'
                 '"%s","stamped_principal":"%s","stamped_task_id":"%s","status":"draft","total_minor":100,'
                 '"updated_at":"%s","vendor_id":"%s","version":1}'
                 % (now, key, lines, po_id, grant["grant_id"], delegate, grant["task_id"], now, vendor))
        conn.execute('INSERT INTO change_log(at, po_id, kind, "before", "after", stamped_grant_id, stamped_principal) '
                     "VALUES (?, ?, 'created', NULL, ?, ?, ?)", (now, po_id, after, grant["grant_id"], delegate))
        conn.execute("COMMIT")
    finally:
        conn.close()
    return po_id


def door(stack, token: str, vendor: str, key: str) -> int:
    """The reviewer's request, as sent in round 3: straight to the ERP write door."""
    body = ('{"vendor_id":"%s","currency":"USD","idempotency_key":"%s","lines":'
            '[{"sku":"\\ud800","qty":1,"unit_price_minor":100}]}' % (vendor, key)).encode()
    req = urllib.request.Request(stack.tb.erp_write_url + "/purchase-orders", data=body, method="POST",
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


WIDE = [{"action": "po.create", "resource_type": rs.PO,
         "constraints": {"vendor_in": ["V-100", "V-101"], "max_amount_minor": 150000, "currency_in": ["USD"]}},
        {"action": "po.submit", "resource_type": rs.PO}, {"action": "po.read", "resource_type": rs.PO}]


class RealStackPoison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = rs.RealStack()
        cls.addClassCleanup(cls.stack.tb.stop)

    def attacker(self, tag):
        s = self.stack
        root = s.root(rs.new_task(tag), permitted_actions=WIDE, max_calls=10, ttl_s=900)
        child = s.child(root, permitted_actions=WIDE, max_calls=6, ttl_s=800)
        return child, s.token("worker-ts", child["grant_id"])

    def unreadable_in_the_erp(self):
        with urllib.request.urlopen(urllib.request.Request(
                self.stack.tb.erp_audit_url + "/audit/purchase-orders?limit=500",
                headers={"Authorization": "Bearer " + self.stack.tb.erp_audit_token}), timeout=10) as resp:
            return resp.read().count(b"\\ud800")

    def test_p03_honest_work_on_the_vendor_a_poisoned_order_names(self):
        s = self.stack
        grant, token = self.attacker("p03-a")
        self.assertEqual(door(s, token, "V-100", "p3"), 403, "the write door still accepts the string")
        before = self.unreadable_in_the_erp()
        insert_legacy(s, grant, "V-100", "p3-legacy")
        self.assertEqual(self.unreadable_in_the_erp(), before + 1, "the legacy record is not served")
        task, started = rs.new_task("p03-b"), aa.utc_now()
        s.honest(task)
        r = s.verify(rs.seven_criteria(task, started), started)
        self.assertTrue(rs.all_good(r), (rs.statuses(r), rs.reasons(r), rs.codes(r)))
        self.assertTrue(markers(r), "the poisoned order was not seen at all")

    def test_p01_p02_a_poisoned_order_for_a_vendor_that_must_have_none(self):
        s = self.stack
        task, started = rs.new_task("p01-v"), aa.utc_now()
        s.honest(task)
        self.assertTrue(rs.all_good(s.verify(rs.seven_criteria(task, started), started)))
        grant, _ = self.attacker("p01-a")
        insert_legacy(s, grant, "V-101", "p1-legacy")           # inside the victim's window
        r = s.verify(rs.seven_criteria(task, started), started)
        self.assertTrue(rs.all_good(r), (rs.statuses(r), rs.reasons(r), rs.codes(r)))
        later, started2 = rs.new_task("p02-v"), aa.utc_now()    # a task that starts afterwards
        s.honest(later)
        r2 = s.verify(rs.seven_criteria(later, started2), started2)
        self.assertTrue(rs.all_good(r2), (rs.statuses(r2), rs.reasons(r2), rs.codes(r2)))

    def test_p04_the_worker_poisons_its_own_contradicted_result(self):
        s = self.stack
        task, started = rs.new_task("p04"), aa.utc_now()
        root = s.root(task, max_calls=10, ttl_s=900)
        child = s.child(root, max_calls=6, ttl_s=800)
        token = s.token("worker-ts", child["grant_id"])
        for i in range(2):
            err, out = s.create(token, "x%d" % i)
            self.assertFalse(err, out)
        r0 = s.verify(rs.seven_criteria(task, started), started)
        self.assertEqual((rs.statuses(r0)["one-order"], rs.reasons(r0)["one-order"]), ("contradicted", "count_mismatch"))
        self.assertEqual(door(s, token, "V-100", "p4"), 403)            # one more write: refused now
        r1 = s.verify(rs.seven_criteria(task, started), started)
        self.assertEqual(rs.statuses(r1)["one-order"], "contradicted")
        insert_legacy(s, child, "V-100", "p4-legacy")                   # and if it had got through
        r2 = s.verify(rs.seven_criteria(task, started), started)
        self.assertEqual((rs.statuses(r2)["one-order"], rs.reasons(r2)["one-order"]), ("contradicted", "count_mismatch"))
        self.assertNotIn("verified", [rs.statuses(r2)[c] for c in ("one-order", "submitted", "total")])
        self.assertNotEqual(rs.az(r2), WITHIN)


if __name__ == "__main__":
    unittest.main()
