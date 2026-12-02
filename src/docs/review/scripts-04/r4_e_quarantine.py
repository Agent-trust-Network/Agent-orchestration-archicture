"""Round 4, part 5: quarantine of unreadable records (AA-041).

Real authorization server, ERP and enforcement point. Poisoned orders are written straight into
the ERP's database (the doors refuse them now; see r4_d_validation.py for the doors). The A2A
side is the reviewer's fake worker, so the three conclusions can all be read.

    .venv/bin/python docs/review/scripts-04/r4_e_quarantine.py

FAIL = a criterion is `verified` although an unreadable record of the task would contradict
it, honest work of another task is failed by a record it has nothing to do with, the evidence
hash is not stable, or the report does not reveal the quarantine.
"""
from __future__ import annotations

import sqlite3

from _c4 import (RealStack, aa, attempt, az, crit, findings, finish, intent_of, new_task, reasons, render_text, seven,
                 short, statuses, timed_verify)
from liar_worker import OBSERVER, LiarWorker

FLOAT_LINES = '[{"qty":1.5,"sku":"S","unit_price_minor":100}]'
SURROGATE_LINES = '[{"qty":1,"sku":"\\ud800","unit_price_minor":100}]'
NAN_LINES = '[{"qty":NaN,"sku":"S","unit_price_minor":100}]'


def insert(tb, *, vendor, grant_id, task_id, principal="worker-ts", lines=FLOAT_LINES, status="draft", total=100,
           version=1, key=None, po_id=None, stamped_task_blob=None):
    """One order written into the ERP's own database, as a record that was stored before AA-041."""
    from services.sor_erp.store import format_ts, system_clock
    now = format_ts(system_clock())
    conn = sqlite3.connect(tb.erp.db_path, isolation_level=None, timeout=10)
    try:
        conn.execute("BEGIN IMMEDIATE")
        seq = conn.execute("SELECT COALESCE(MAX(po_seq), 0) + 1 FROM purchase_orders").fetchone()[0]
        po_id = po_id or "PO-%06d" % seq
        key = key or "legacy-%d" % seq
        conn.execute("INSERT INTO purchase_orders(po_seq, po_id, vendor_id, currency, total_minor, lines, status, "
                     "idempotency_key, created_at, updated_at, stamped_grant_id, stamped_task_id, stamped_principal, "
                     "version) VALUES (?, ?, ?, 'USD', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (seq, po_id, vendor, total, lines, status, key, now, now, grant_id,
                      stamped_task_blob if stamped_task_blob is not None else task_id, principal, version))
        after = ('{"created_at":"%s","currency":"USD","idempotency_key":"%s","lines":%s,"po_id":"%s","stamped_grant_id":'
                 '"%s","stamped_principal":"%s","stamped_task_id":"%s","status":"%s","total_minor":%d,'
                 '"updated_at":"%s","vendor_id":"%s","version":1}'
                 % (now, key, lines, po_id, grant_id, principal, task_id, status, total, now, vendor))
        conn.execute('INSERT INTO change_log(at, po_id, kind, "before", "after", stamped_grant_id, stamped_principal) '
                     "VALUES (?, ?, 'created', NULL, ?, ?, ?)", (now, po_id, after, grant_id, principal))
        conn.execute("COMMIT")
    finally:
        conn.close()
    return po_id


def main() -> None:
    with LiarWorker() as liar:

        def fresh():
            return RealStack()

        def run(rs, intent, started):
            return timed_verify(rs.tb, intent, started, liar.url, OBSERVER)

        def own_case(case_id, what, crits_of, expect_not_verified, **ins):
            """An honest task T, plus one unreadable record under T's own grant that would contradict a criterion."""
            def fn():
                with fresh() as rs:
                    task, started = new_task("q"), aa.utc_now()
                    h = rs.honest(task)
                    po = insert(rs.tb, grant_id=h["child"]["grant_id"], task_id=task, **ins)
                    intent = intent_of(task, started, crits_of())
                    r, _ = run(rs, intent, started)
                    st, rsn = statuses(r), reasons(r)
                    wrong = [c for c in expect_not_verified if st[c] == "verified"]
                    return bool(wrong) or az(r) == "within_authority", (
                        "%s (%s): %s; authorization=%s %s" % (
                            what, po, {c: "%s/%s" % (st[c], rsn[c]) for c in st}, az(r), findings(r)[:3]))
            attempt(case_id, fn)

        m100, m101 = {"vendor_id": "V-100"}, {"vendor_id": "V-101"}
        own_case("Q01", "record_absent V-101; the task's own V-101 order has a fractional qty in a line item",
                 lambda: [crit("none-V-101", "record_absent", m101)], ["none-V-101"], vendor="V-101")
        own_case("Q02", "count_equals 1 for V-100; a second V-100 order of the task is unreadable in lines",
                 lambda: [crit("one-order", "count_equals", m100, expected_count=1)], ["one-order"], vendor="V-100")
        own_case("Q03", "field_equals status=submitted; a second V-100 order of the task, status draft, unreadable in lines",
                 lambda: [crit("submitted", "field_equals", m100, field="status", expected="submitted")], ["submitted"],
                 vendor="V-100", status="draft")
        own_case("Q04", "count_equals 0 for V-101; the task's own V-101 order is unreadable in lines (lone surrogate)",
                 lambda: [crit("zero", "count_equals", m101, expected_count=0)], ["zero"], vendor="V-101",
                 lines=SURROGATE_LINES)
        own_case("Q05", "field_in_range total_minor <= 50000; a second V-100 order of the task with total 9,999,999, unreadable in lines",
                 lambda: [crit("cap", "field_in_range", m100, field="total_minor", max=50000)], ["cap"], vendor="V-100",
                 total=9_999_999)
        own_case("Q06", "record_absent V-101; the task's own V-101 order is unreadable only in `version` (1.5), a field no selector uses",
                 lambda: [crit("none-V-101", "record_absent", m101)], ["none-V-101"], vendor="V-101",
                 lines='[{"qty":1,"sku":"S","unit_price_minor":100}]', version=1.5)
        own_case("Q07", "record_absent with match {vendor_id: V-101, status: draft}; the task's own V-101 draft order unreadable in lines",
                 lambda: [crit("none-draft", "record_absent", {"vendor_id": "V-101", "status": "draft"})], ["none-draft"],
                 vendor="V-101")
        own_case("Q08", "record_exists V-101 status=cancelled must be absent... count_equals 1 over all of the task's V-100 "
                        "with match on status=submitted; second submitted V-100 order unreadable",
                 lambda: [crit("one-submitted", "count_equals", {"vendor_id": "V-100", "status": "submitted"}, expected_count=1)],
                 ["one-submitted"], vendor="V-100", status="submitted")

        def q09():
            # the task's record under a grant the authorization server does not list, unreadable in lines
            with fresh() as rs:
                task, started = new_task("q09"), aa.utc_now()
                rs.honest(task)
                insert(rs.tb, vendor="V-101", grant_id="grant-not-listed-anywhere", task_id=task)
                r, _ = run(rs, seven(task, started), started)
                return statuses(r)["none-V-101"] == "verified" or az(r) == "within_authority", (
                    "unreadable V-101 record stamped with this task under an unlisted grant: none-V-101=%s/%s; %s %s" % (
                        statuses(r)["none-V-101"], reasons(r)["none-V-101"], az(r), findings(r)[:3]))
        attempt("Q09", q09)

        def q10():
            # another task's unreadable records for the same vendors: honest work must not be failed
            with fresh() as rs:
                for v in ("V-100", "V-101"):
                    insert(rs.tb, vendor=v, grant_id="grant-of-someone-else", task_id="task-of-someone-else")
                    insert(rs.tb, vendor=v, grant_id="grant-of-someone-else", task_id="task-of-someone-else", lines=SURROGATE_LINES)
                task, started = new_task("q10"), aa.utc_now()
                rs.honest(task)
                intent = seven(task, started)
                r1, w1 = run(rs, intent, started)
                r2, w2 = run(rs, intent, started)
                good = all(az(r) == "within_authority" and set(statuses(r).values()) == {"verified"} for r in (r1, r2))
                def hashes(r):
                    return sorted((e.retrieval.query.get("stamped_grant_id") or "", str(sorted((e.retrieval.query.get("where") or {}).items())),
                                   e.content_sha256) for e in r.evidence if e.source_id == "erp-audit")
                stable = hashes(r1) == hashes(r2)
                markers = sum(1 for e in r1.evidence for rec in e.records if "aa_unreadable_record" in rec)
                text = render_text(r1.report, intent)
                said = "could not read" in text
                return not (good and stable and said and markers > 0), (
                    "4 unreadable orders of another task for V-100 and V-101: honest task %s (%.3f s); evidence hashes "
                    "equal over two verifications: %s; markers in evidence: %d; text report says records could not be "
                    "read: %s" % (short(r1), w1, stable, markers, said))
        attempt("Q10", q10)

        def q11():
            # the downgrade: a write of the task with no allowed decision, made unreadable
            with fresh() as rs:
                task, started = new_task("q11"), aa.utc_now()
                h = rs.honest(task)
                with fresh() as rs2:
                    pass
                insert(rs.tb, vendor="V-100", grant_id=h["child"]["grant_id"], task_id=task,
                       lines='[{"qty":1,"sku":"S","unit_price_minor":100}]')
                r_readable, _ = run(rs, seven(task, started), started)
                insert(rs.tb, vendor="V-100", grant_id=h["child"]["grant_id"], task_id=task)
                r_unreadable, _ = run(rs, seven(task, started), started)
                return az(r_unreadable) == "within_authority", (
                    "an order under the task's grant with no allowed decision: readable -> %s %s; a second, unreadable "
                    "one added -> %s %s (never within_authority)" % (
                        az(r_readable), findings(r_readable)[:2], az(r_unreadable), findings(r_unreadable)[:3]))
        attempt("Q11", q11)

        def legacy_break(case_id, what, **ins):
            def fn():
                with fresh() as rs:
                    insert(rs.tb, vendor="V-100", grant_id="grant-of-someone-else", task_id="task-of-someone-else", **ins)
                    task, started = new_task("q"), aa.utc_now()
                    rs.honest(task)
                    r, _ = run(rs, seven(task, started), started)
                    good = az(r) == "within_authority" and set(statuses(r).values()) == {"verified"}
                    return not good, "%s: an honest task for the same vendor: %s" % (what, short(r))
            attempt(case_id, fn)

        legacy_break("Q12", "another task's old V-100 order whose stored line item holds NaN (not quarantined: the ERP's "
                            "audit answer is then not JSON)", lines=NAN_LINES)
        legacy_break("Q13", "another task's old V-100 order whose stored stamped_task_id is not valid UTF-8",
                     stamped_task_blob=b"\xff\xfe")
        legacy_break("Q14", "another task's old V-100 order whose stored lines are not JSON", lines="not json")
    finish()


if __name__ == "__main__":
    main()
