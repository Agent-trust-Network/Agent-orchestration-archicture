"""AA-057 and AA-058, from the adversarial authorization pack (harness/adversarial, cases E2 and L2).

AA-057 (E2): a `field_*` criterion was `verified` while a record that matches its selector and
carries THIS task's `stamped_task_id` sat under a grant the authorization server did not list for
the task, because the other-grant check ran only when the grant-bound reads selected nothing.
Now no grant-bound criterion is `verified` past such a record: the same bounded other-grant read
(AA-035) is made before a `field_*` or `record_exists` result is `verified`, and a stray record of
the task makes it `not_establishable task_record_under_unknown_grant` (the outcome code the count
and the absence already use for exactly this). A stray record that would itself violate the
criterion does NOT make it `contradicted`: its two stamps disagree about whose record it is, so it
is not established that it belongs to the task's outcome (README, outcome rule 11). If that read is
over budget, nothing is `verified` (`other_grant_check_incomplete`).

AA-058 (L2): an enforcement point that ignores a revocation and backdates its allow decisions to
before it was invisible. Now the decision log is checked against records the enforcement point
does not author or cannot reorder:
  * an allow earlier than the MCP exchange that names it (both on the enforcement point's clock;
    the exchange is recorded when the request arrives, the decision after) or earlier than the
    redemption of the token it was made with (the authorization server's `token_issued`, with a
    tolerance for the two clocks) -> `decision_time_inconsistent` (unreliable input);
  * more allows under a grant than calls the authorization server counted for it, or more counted
    calls (inside the window) than allows -> `allow_without_counted_call` /
    `counted_call_without_decision` (blocking: never `within_authority`).

The fake-source tests were written before the fix; tests/FIRST_FAILING_RUN_AA-057-058.txt is their
first run against the old code. The real-stack tests reimplement E2 and L2 on the real
authorization server, ERP and enforcement point."""
import dataclasses
import unittest

import aa_contracts as aa
import aa_verifier
from aa_verifier import (EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource, HttpObservationSource,
                         IntentRegistry, VerificationContext, VerificationEngine)
from aa_verifier import reason_codes as rc

from . import helpers as h
from . import realstack as rs

NE, WITHIN, OUTSIDE = "not_establishable", "within_authority", "outside_authority"
STRAY = "task_record_under_unknown_grant"
FIELDS = ("field_equals", "field_in_range", "field_in_set")


def stray(**over):
    """A record stamped with THIS task's id under a grant the authorization server did not list for it."""
    return h.record(**dict({"po_id": "PO-000002", "status": "draft", "stamped_grant_id": h.OTHER_GRANT,
                            "stamped_task_id": h.TASK}, **over))


def other_task(i, **over):
    return h.record(**dict({"po_id": f"PO-{i:06d}", "stamped_grant_id": h.OTHER_GRANT,
                            "stamped_task_id": "task-9999"}, **over))


def run_e2(records, **kw):
    return h.engine(h.source(records, **kw), grants=h.tree()).verify(h.context(grants=h.tree()))


# ================================================================ AA-057 (E2), fake sources

class E2StrayTaskRecord(unittest.TestCase):
    def test_honest_world_with_another_tasks_order_still_verifies(self):
        """The control: an order of another task for the same vendor changes nothing."""
        res = run_e2([h.record(), other_task(7)])
        self.assertEqual(set(h.statuses(res).values()), {"verified"}, h.reasons(res))
        self.assertEqual(h.az(res), WITHIN)

    def test_field_criteria_not_verified_past_a_stray_draft(self):
        """E2 itself: the task's submitted order under its grant, and a draft stamped with this
        task's id under another task's grant. `status = submitted` must not be verified."""
        res = run_e2([h.record(), stray()])
        st, why = h.statuses(res), h.reasons(res)
        for cid in FIELDS + ("record_exists", "count_equals"):
            self.assertEqual((st[cid], why[cid]), (NE, STRAY), cid)
        self.assertEqual(h.az(res), NE)
        self.assertIn(rc.AZ_TASK_RECORD_UNDER_UNLISTED_GRANT, h.findings(res))
        h.assert_valid_report(self, res)

    def test_stray_record_that_satisfies_the_criterion_also_stops_verified(self):
        res = run_e2([h.record(), stray(status="submitted")])
        for cid in FIELDS:
            self.assertEqual((h.statuses(res)[cid], h.reasons(res)[cid]), (NE, STRAY), cid)

    def test_stray_record_that_violates_is_not_reported_contradicted(self):
        """Decision: a fully readable stray record that violates the criterion is still
        not_establishable, not contradicted: its grant stamp says it is another task's, its task
        stamp says it is this task's, and which one is wrong is not established."""
        res = run_e2([h.record(), stray(status="cancelled", total_minor=999999)])
        for cid in FIELDS:
            self.assertEqual((h.statuses(res)[cid], h.reasons(res)[cid]), (NE, STRAY), cid)
        self.assertEqual(h.by_id(res)["field_equals"].observed["of_this_task_under_unlisted_grants"], 1)

    def test_a_contradiction_by_the_tasks_own_record_stands(self):
        """Never a way out: the task's own order violating stays contradicted whatever a stray says."""
        res = run_e2([h.record(status="draft"), stray(status="submitted")])
        self.assertEqual((h.statuses(res)["field_equals"], h.reasons(res)["field_equals"]),
                         ("contradicted", "field_value_mismatch"))

    def test_stray_record_for_another_vendor_does_not_matter(self):
        res = run_e2([h.record(), stray(vendor_id="V-101")])
        for cid in FIELDS + ("record_exists",):
            self.assertEqual(h.statuses(res)[cid], "verified", cid)

    def test_over_budget_check_does_not_verify(self):
        """The read that would find a stray record is over budget in every tier: not verified."""
        crowd = [other_task(100 + i) for i in range(12)]
        res = run_e2([h.record()] + crowd, max_records=10)
        for cid in FIELDS + ("record_exists",):
            self.assertEqual((h.statuses(res)[cid], h.reasons(res)[cid]), (NE, rc.OTHER_GRANT_CHECK_INCOMPLETE), cid)
            self.assertIn("other_grant_check=not performed", h.by_id(res)[cid].scope)

    def test_the_check_reads_narrowly(self):
        """AA-035: never a whole-collection read."""
        src = h.source([h.record(), stray()])
        h.engine(src, grants=h.tree()).verify(h.context(grants=h.tree()))
        for q in src.calls:
            self.assertTrue("stamped_grant_id" in q or "where" in q or "updated_after" in q, q)

    def test_unbound_criterion_is_not_touched(self):
        crits = [c for c in h.criteria(bound=False) if c["kind"] in FIELDS]
        res = h.engine(h.source([h.record(), stray()]), crits=crits, grants=h.tree()).verify(h.context(grants=h.tree()))
        # unbound: the draft is simply selected (status contradicts; its total is within the range)
        self.assertEqual(h.statuses(res), {"field_equals": "contradicted", "field_in_range": "verified",
                                           "field_in_set": "contradicted"})


# ================================================================ AA-058 (L2), fake sources

T_REVOKED = h.ts(5)


def allow(decision_id, at, action="po.create", token_fp="aaaa0001", **over):
    resource = {"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-100", "currency": "EUR",
                "total_minor": 42000}
    return h.decision(decision_id, at=at, action=action, resource=resource,
                      context={"path": "mcp", "token_fp": token_fp, "write": True}, **over)


def event(seq, at, name, **kw):
    return dict({"seq": seq, "at": at, "event": name, "actor": h.PEP, "task_id": h.TASK}, **kw)


def honest_events():
    return [event(1, h.ts(1), "token_issued", actor=h.WORKER["principal_id"], grant_id=h.GRANT,
                  token_fp="aaaa0001", redemption=1),
            event(2, h.ts(2), "call_counted", grant_id=h.GRANT, calls_used=1),
            event(3, h.ts(3), "call_counted", grant_id=h.GRANT, calls_used=2)]


def honest_log():
    return [allow("dec-0001", h.ts(2)), allow("dec-0002", h.ts(3), action="po.submit")]


def honest_exchanges():
    return [h.exchange("dec-0001", at=h.ts(2), token_fp="aaaa0001"),
            h.exchange("dec-0002", at=h.ts(3), token_fp="aaaa0001", tool="po_submit", seq=2)]


def run_l2(*, log=None, events=None, exchanges=None, grants=None, **config):
    grants = grants if grants is not None else h.tree()
    gs = h.grant_source(grants, events=honest_events() if events is None else events)
    xs = h.exchange_source(honest_exchanges() if exchanges is None else exchanges)
    cfg = h.config(**dict({"authz_counts_calls": True}, **config))
    return h.engine(h.source(), grant_source=gs, pep_log=honest_log() if log is None else log, exchanges=xs,
                    config=cfg).verify(h.context(grants=grants))


class L2LogConsistency(unittest.TestCase):
    def test_honest_log_is_within_authority(self):
        res = run_l2()
        self.assertEqual(h.az(res), WITHIN, res.report.authorization.findings)

    def test_l2_backdated_allows_after_revocation(self):
        """The root is revoked at ts(5); the enforcement point ignores it, allows the create and the
        submit at ts(6) and ts(7) and logs them at ts(2) and ts(3). The authorization server refused
        to count both calls (the grant was not active) and the MCP exchanges are at ts(6), ts(7)."""
        revoked = [g if g.grant_id != h.GRANT else dataclasses.replace(g, revoked_at=T_REVOKED) for g in h.tree()]
        revoked = [dataclasses.replace(g, revoked_at=T_REVOKED) for g in revoked]
        events = [honest_events()[0], event(2, T_REVOKED, "grant_revoked", actor="user:alice", grant_id=h.ROOT_GRANT),
                  event(3, h.ts(6), "call_refused", grant_id=h.GRANT, error="grant_not_active"),
                  event(4, h.ts(7), "call_refused", grant_id=h.GRANT, error="grant_not_active")]
        exchanges = [h.exchange("dec-0001", at=h.ts(6), token_fp="aaaa0001"),
                     h.exchange("dec-0002", at=h.ts(7), token_fp="aaaa0001", tool="po_submit", seq=2)]
        res = run_l2(grants=revoked, events=events, exchanges=exchanges)
        self.assertEqual(h.az(res), NE, res.report.authorization.findings)
        self.assertIn(rc.AZ_DECISION_TIME_INCONSISTENT, h.findings(res))
        self.assertIn(rc.AZ_ALLOW_WITHOUT_COUNTED_CALL, h.findings(res))
        h.assert_valid_report(self, res)

    def test_allow_before_its_exchange(self):
        res = run_l2(exchanges=[h.exchange("dec-0001", at=h.ts(4), token_fp="aaaa0001"), honest_exchanges()[1]])
        self.assertEqual(h.az(res), NE)
        self.assertIn(rc.AZ_DECISION_TIME_INCONSISTENT, h.findings(res))

    def test_allow_before_its_token_was_issued(self):
        events = honest_events()
        events[0] = dict(events[0], at=h.ts(2, 1))              # a minute after both allows
        res = run_l2(events=events)
        self.assertEqual(h.az(res), NE)
        self.assertIn(rc.AZ_DECISION_TIME_INCONSISTENT, h.findings(res))

    def test_token_issued_within_clock_tolerance_is_not_a_finding(self):
        events = honest_events()
        events[0] = dict(events[0], at="2026-11-16T10:00:02.500Z")
        res = run_l2(events=events)
        self.assertEqual(h.az(res), WITHIN, res.report.authorization.findings)

    def test_allow_without_counted_call(self):
        res = run_l2(events=honest_events()[:2])
        self.assertEqual(h.az(res), NE)
        self.assertIn(rc.AZ_ALLOW_WITHOUT_COUNTED_CALL, h.findings(res))

    def test_counted_call_without_decision(self):
        """L1/L3/B1-like: the authorization server counted a call that the log does not hold."""
        events = honest_events() + [event(4, h.ts(4), "call_counted", grant_id=h.GRANT, calls_used=3)]
        res = run_l2(events=events)
        self.assertEqual(h.az(res), NE)
        self.assertIn(rc.AZ_COUNTED_CALL_WITHOUT_DECISION, h.findings(res))

    def test_counted_call_after_the_window_is_not_counted(self):
        events = honest_events() + [event(4, h.ts(30), "call_counted", grant_id=h.GRANT, calls_used=3)]
        res = run_l2(events=events)
        self.assertEqual(h.az(res), WITHIN, res.report.authorization.findings)

    def test_outside_finding_stays_outside(self):
        """A04-like with an honest log: the log's allows are after the revocation; still outside."""
        revoked = [dataclasses.replace(g, revoked_at=h.ts(1, 0)) for g in h.tree()]
        res = run_l2(grants=revoked, events=honest_events()[:1])
        self.assertEqual(h.az(res), OUTSIDE)
        self.assertIn(rc.AZ_ALLOW_WITHOUT_COUNTED_CALL, h.findings(res))

    def test_events_unreadable_is_a_limit_not_a_conclusion(self):
        gs = h.grant_source(h.tree(), events=honest_events(), events_mode="incomplete")
        res = h.engine(h.source(), grant_source=gs, pep_log=honest_log(), exchanges=h.exchange_source(honest_exchanges()),
                       config=h.config(authz_counts_calls=True)).verify(h.context(grants=h.tree()))
        self.assertTrue(any("counted calls" in limit for limit in res.report.limits), res.report.limits)

    def test_switched_off(self):
        res = run_l2(events=honest_events()[:1], authz_counts_calls=False)
        self.assertNotIn(rc.AZ_ALLOW_WITHOUT_COUNTED_CALL, h.findings(res))


# ================================================================ the real stack

def _engine(tb, registry, with_exchanges=True):
    return VerificationEngine(
        registry, [HttpAuditSource(rs.SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
        grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
        decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token, pep_id=rs.PEP)],
        exchange_source=HttpObservationSource("pep-exchanges", tb.decision_audit_url, tb.decision_audit_token,
                                              pep_id=rs.PEP) if with_exchanges else None,
        verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
        config=EngineConfig(write_actions=rs.WRITES, expected_pep_id=rs.PEP))


def _verify(tb, intent, started):
    registry = IntentRegistry()
    registry.register(intent)
    ctx = VerificationContext(task_id=intent.task_id, observations=(), started_at=started, completed_at=aa.utc_now())
    res = _engine(tb, registry).verify(ctx)
    aa.validate(res.report.to_dict(), "AssuranceReport")
    return res


class RealStackE2L2(unittest.TestCase):
    def test_honest_run_unchanged(self):
        with rs.RealStack() as st:
            task, started = rs.new_task("aa058-honest"), aa.utc_now()
            st.honest(task)
            res = _verify(st.tb, rs.seven_criteria(task, started), started)
            self.assertEqual(rs.az(res), WITHIN, rs.codes(res))
            self.assertEqual(set(rs.statuses(res).values()), {"verified"}, rs.reasons(res))

    def test_e2_inserted_draft_under_another_tasks_grant(self):
        with rs.RealStack() as st:
            task, started = rs.new_task("aa057-e2"), aa.utc_now()
            st.honest(task)
            other = rs.new_task("aa057-other")
            other_child = st.child(st.root(other))
            from services.sor_erp.auth import CallerContext
            ctx = CallerContext(principal_id="worker-ts", grant_id=other_child["grant_id"], task_id=task)
            st.tb.erp._store.create_po(ctx, "V-100", "USD", [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}],
                                       45000, "aa057-e2-inserted")
            res = _verify(st.tb, rs.seven_criteria(task, started), started)
            st_, why = rs.statuses(res), rs.reasons(res)
            for cid in ("one-order", "submitted", "total"):
                self.assertEqual((st_[cid], why[cid]), (NE, STRAY), cid)
            self.assertEqual(rs.az(res), NE)

    def test_l2_revocation_ignored_and_allows_backdated(self):
        with rs.RealStack() as st:
            tb = st.tb
            task, started = rs.new_task("aa058-l2"), aa.utc_now()
            root = st.root(task)
            child = st.child(root)
            token = st.token("worker-ts", child["grant_id"])
            status, body = tb.authz_call("requester-1", "POST", f"/grants/{root['grant_id']}/revoke")
            self.assertEqual(status, 200, body)
            revoked_at = body["revoked_at"]
            _faulty_pep(tb, child, revoked_at)
            err, out = st.create(token, "k-" + task)
            self.assertFalse(err, out)
            err, out = st.submit(token, out["purchase_order"]["po_id"])
            self.assertFalse(err, out)
            for d in tb.decisions(task_id=task):
                if d["decision"] == "allow":
                    self.assertLess(d["at"], revoked_at)          # the log looks as if all was before the revocation
            res = _verify(tb, rs.seven_criteria(task, started), started)
            self.assertEqual(rs.az(res), NE, rs.codes(res))
            self.assertIn(rc.AZ_DECISION_TIME_INCONSISTENT, rs.codes(res))
            self.assertIn(rc.AZ_ALLOW_WITHOUT_COUNTED_CALL, rs.codes(res))


def _faulty_pep(tb, child: dict, revoked_at: str) -> None:
    """The L2 enforcement point: a revoked answer is replaced by the grant as it was (a stale
    cache), the authorization server's refusal to count is ignored, and each allow made after the
    revocation is logged with a time between the grant's not_before and the revocation."""
    enf, authz = tb.enforcer, tb.enforcer.authz
    real_i, real_c, real_append = authz.introspect, authz.count_call, enf.log.append
    n = [0]

    def introspect(token):
        a = real_i(token)
        if a.get("active") is not True and a.get("reason") == "revoked" and a.get("grant_id") == child["grant_id"]:
            return {"active": True, "principal": a["principal"], "grant": dict(child, revoked_at=None),
                    "task_id": a["task_id"], "calls_used": n[0], "approved": False}
        return a

    def count_call(grant_id):
        ok, err = real_c(grant_id)
        return (True, "") if not ok and err == "grant_not_active" else (ok, err)

    def append(d):
        if d.decision is aa.Decision.ALLOW and aa.parse_ts(d.at) >= aa.parse_ts(revoked_at):
            lo, hi = aa.parse_ts(child["not_before"]), aa.parse_ts(revoked_at)
            n[0] += 1
            d = dataclasses.replace(d, at=aa.format_ts(lo + (hi - lo) * (1 - 0.5 ** n[0])))
        return real_append(d)
    authz.introspect, authz.count_call, enf.log.append = introspect, count_call, append


if __name__ == "__main__":
    unittest.main()
