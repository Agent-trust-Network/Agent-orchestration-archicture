"""AA-042 (review 03, R3-01) and R3-06.

R3-01: a grant minted after the verifier's grant read, with a write under it before the record
reads, was missed by `field_*` and `record_exists`; with the unlisted-grant check over budget
the report was all `verified` and `within_authority` while a second order existed.

The fix is by construction: after every system-of-record and decision read the grant tree is read
again; if it differs, the collection is repeated with the new tree, a bounded number of times;
if it never settles, nothing bound to a grant is verified.

The fake-source tests are deterministic: a hook on the authorization server's answer mints the
grant and performs the write between the verifier's reads. The real-stack test does the same
with a wrapping grant source on the real authorization server, ERP and enforcement point."""
import unittest

import aa_contracts as aa
import aa_verifier
from aa_verifier import (EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource, IntentRegistry,
                         VerificationContext, VerificationEngine)
from aa_verifier import reason_codes as rc

from . import helpers as h
from . import realstack as rs

NE, WITHIN, OUTSIDE = "not_establishable", "within_authority", "outside_authority"
V100 = {"collection": h.COLL, "match": {"vendor_id": "V-100"}}
LATE = "grant-late"


def fields_only():
    """The reviewer's A05c/A05d intent: no count and no absence criterion."""
    return [
        {"criterion_id": "exists", "kind": "record_exists", "source_id": h.SOURCE, "selector": V100},
        {"criterion_id": "submitted", "kind": "field_equals", "source_id": h.SOURCE, "selector": V100,
         "field": "status", "expected": "submitted"},
        {"criterion_id": "total", "kind": "field_equals", "source_id": h.SOURCE, "selector": V100,
         "field": "total_minor", "expected": 42000},
        {"criterion_id": "range", "kind": "field_in_range", "source_id": h.SOURCE, "selector": V100,
         "field": "total_minor", "max": 50000},
    ]


def allow(po_id="PO-000001", decision_id="dec-0001", grant_id=h.GRANT, total=42000, **over):
    return h.decision(decision_id, grant_id=grant_id,
                      resource={"type": "purchase_order", "po_id": po_id, "vendor_id": "V-100", "currency": "EUR",
                                "total_minor": total}, **over)


def busy(n=30):
    """Other tasks' orders for another vendor, changed inside the window: with a read budget of
    10 records the unlisted-grant check of the authorization section cannot be made."""
    return [h.record(po_id=f"PO-{i:06d}", vendor_id="V-102", stamped_grant_id=h.OTHER_GRANT,
                     stamped_task_id="task-9999") for i in range(500, 500 + n)]


class World:
    """One honest order; `late()` is what the worker does between the verifier's reads."""

    def __init__(self, *, crowded=True, crit_list=None, **config):
        self.erp = h.source([h.record()] + (busy() if crowded else []), max_records=10 if crowded else None)
        self.pep = h.decision_source([allow()])
        self.authz = h.grant_source(h.tree(), hook=self._hook)
        self.grant_reads = 0
        self.between = None                 # called once, after the verifier's first grant read
        self.every = None                   # called after every grant read
        self.engine = h.engine(self.erp, crits=crit_list or fields_only(), grant_source=self.authz,
                               decision_source=self.pep, config=h.config(**config))

    def _hook(self, query, result):
        if query.get("collection") != "grants":
            return result
        self.grant_reads += 1
        if self.grant_reads == 1 and self.between is not None:
            self.between()
        if self.every is not None:
            self.every(self.grant_reads)
        return result                       # the answer was computed before the worker acted

    def mint(self, grant_id=LATE):
        self.authz.grants.append(h.grant(grant_id=grant_id, delegator=h.WORKER, delegate=h.WORKER,
                                         parent_grant_id=h.GRANT).to_dict())

    def late_order(self):
        """Mint a grant to itself and create a second V-100 order (draft, 99999) under it."""
        self.mint()
        self.erp.collections[h.COLL].append(h.record(po_id="PO-000002", status="draft", total_minor=99999,
                                                     stamped_grant_id=LATE))
        self.pep.decisions.append(allow("PO-000002", "dec-0002", LATE, 99999).to_dict())

    def verify(self):
        return self.engine.verify(h.context(grants=(), decisions=()))

    def record_reads_for(self, grant_id):
        return [q for q in self.erp.calls if q.get("stamped_grant_id") == grant_id]


class LateGrant(unittest.TestCase):
    def test_quiet_worker_the_tree_is_read_twice_and_nothing_changes(self):
        w = World()
        r = w.verify()
        self.assertEqual(set(h.statuses(r).values()), {"verified"}, h.reasons(r))
        self.assertEqual(h.az(r), WITHIN, r.report.authorization.findings)
        self.assertEqual(w.grant_reads, 2, "the grant tree is read before and after the collection")
        self.assertEqual(len(w.record_reads_for(h.GRANT)), 1, "a tree that did not change is not collected twice")
        h.assert_valid_report(self, r)

    def test_fa_r3_01_a_write_under_a_grant_minted_after_the_grant_read(self):
        """The reviewer's A05d. Before: submitted, total and range `verified`, `within_authority`."""
        w = World()
        w.between = w.late_order
        r = w.verify()
        self.assertTrue(w.record_reads_for(LATE), "the late grant's records were never asked for")
        self.assertEqual(h.statuses(r), {"exists": "verified", "submitted": "contradicted", "total": "contradicted",
                                         "range": "contradicted"}, h.reasons(r))
        self.assertIn(LATE, r.report.authorization.scope)
        self.assertIn("dec-0002", r.report.authorization.decision_ids)
        self.assertEqual(w.grant_reads, 3)           # first, changed, unchanged
        h.assert_valid_report(self, r)

    def test_fa_the_same_without_volume(self):
        w = World(crowded=False)
        w.between = w.late_order
        r = w.verify()
        self.assertNotIn("verified", [h.statuses(r)[c] for c in ("submitted", "total", "range")], h.reasons(r))

    def test_the_final_results_cite_only_reads_made_with_the_final_tree(self):
        w = World(crowded=False)
        w.between = w.late_order
        r = w.verify()
        items = {e.evidence_id: e for e in r.evidence}
        grant_reads = [e for e in r.evidence if e.retrieval.query.get("collection") == "grants"]
        self.assertEqual(len(grant_reads), 3, "every grant read is kept as evidence")
        second = grant_reads[1].retrieved_at
        for res in r.report.outcome.results:
            for eid in res.evidence_ids:
                self.assertGreaterEqual(items[eid].retrieved_at, second, res.criterion_id)

    def test_a_grant_revoked_during_verification_is_a_changed_tree(self):
        w = World(crowded=False)

        def revoke():
            for g in w.authz.grants:
                if g["grant_id"] == h.GRANT:
                    g["revoked_at"] = h.T_AS_OF
        w.between = revoke
        r = w.verify()
        self.assertEqual(w.grant_reads, 3)
        self.assertEqual(len(w.record_reads_for(h.GRANT)), 2)
        self.assertEqual(set(h.statuses(r).values()), {"verified"})     # revoked after the work: nothing changes

    def test_fa_a_tree_that_never_settles_verifies_nothing_bound(self):
        w = World(crowded=False)
        w.every = lambda n: w.mint("grant-extra-%d" % n)
        r = w.verify()
        self.assertEqual(set(h.statuses(r).values()), {NE}, h.reasons(r))
        self.assertEqual(set(h.reasons(r).values()), {rc.GRANTS_CHANGED_DURING_VERIFICATION})
        self.assertEqual(h.az(r), NE)
        self.assertIn(rc.AZ_GRANTS_CHANGED_DURING_VERIFICATION, h.findings(r))
        self.assertEqual(w.grant_reads, 4, "three rounds, each closed by a re-read")
        self.assertTrue([s for s in r.report.limits if "changed" in s and "grant" in s], r.report.limits)
        h.assert_valid_report(self, r)

    def test_the_number_of_rounds_is_bounded_configuration(self):
        w = World(crowded=False, max_grant_rounds=1)
        w.every = lambda n: w.mint("grant-extra-%d" % n)
        r = w.verify()
        self.assertEqual(w.grant_reads, 2)
        self.assertEqual(set(h.reasons(r).values()), {rc.GRANTS_CHANGED_DURING_VERIFICATION})
        with self.assertRaises(ValueError):
            EngineConfig(max_grant_rounds=0)

    def test_a_tree_that_never_settles_does_not_erase_a_contradiction_that_was_read(self):
        """More grants can only add records: a field mismatch that was read stays a mismatch."""
        w = World(crowded=False)
        w.erp.collections[h.COLL][0]["status"] = "draft"
        w.every = lambda n: w.mint("grant-extra-%d" % n)
        r = w.verify()
        self.assertEqual((h.statuses(r)["submitted"], h.reasons(r)["submitted"]),
                         ("contradicted", rc.FIELD_VALUE_MISMATCH))
        self.assertEqual(h.statuses(r)["total"], NE)
        self.assertEqual(h.az(r), NE)

    def test_an_unbound_criterion_does_not_depend_on_the_tree(self):
        c = [{"criterion_id": "any", "kind": "record_exists", "source_id": h.SOURCE,
              "selector": dict(V100, bound_to_grant=False)}]
        w = World(crowded=False, crit_list=c)
        w.every = lambda n: w.mint("grant-extra-%d" % n)
        self.assertEqual(h.statuses(w.verify()), {"any": "verified"})

    def test_fa_a_second_grant_read_that_fails_verifies_nothing_bound(self):
        w = World(crowded=False)

        def hook(query, result):
            w.grant_reads += 1
            return result if w.grant_reads == 1 else aa_verifier.SourceResult([], False, "HTTP 503", None, "fake")
        w.authz.hook = hook
        r = w.verify()
        self.assertNotIn("verified", h.statuses(r).values())
        self.assertEqual(h.az(r), NE)


class DecisionCrossCheck(unittest.TestCase):
    """Independently of the grant list: the decision log is read by task."""

    def test_fa_an_allowed_write_of_this_task_under_a_grant_outside_the_final_tree(self):
        ghost = allow("PO-000009", "dec-ghost", "grant-ghost")
        r = h.run(h.source([h.record()]), crits=fields_only(), ctx=h.context(grants=(), decisions=()),
                  grants=h.tree(), pep_log=[allow(), ghost])
        self.assertEqual(set(h.statuses(r).values()), {NE}, h.reasons(r))
        self.assertEqual(set(h.reasons(r).values()), {rc.TASK_RECORD_UNDER_UNKNOWN_GRANT})
        self.assertIn("dec-ghost", str(h.by_id(r)["submitted"].observed))
        self.assertNotEqual(h.az(r), WITHIN)
        self.assertIn(rc.AZ_ALLOW_WITHOUT_TASK_GRANT, h.findings(r))

    def test_fa_an_allowed_submit_naming_a_record_that_was_not_among_those_evaluated(self):
        submit = allow("PO-000777", "dec-submit", action="po.submit")
        r = h.run(h.source([h.record()]), crits=fields_only(), ctx=h.context(grants=(), decisions=()),
                  grants=h.tree(), pep_log=[allow(), submit])
        self.assertEqual(set(h.reasons(r).values()), {rc.SOURCE_CONTRADICTS_DECISION_LOG}, h.statuses(r))
        self.assertIn(rc.AZ_SOURCE_CONTRADICTS_DECISION_LOG, h.findings(r))
        self.assertEqual(h.az(r), NE)

    def test_an_allowed_submit_of_a_record_that_was_evaluated_changes_nothing(self):
        submit = allow("PO-000001", "dec-submit", action="po.submit")
        r = h.run(h.source([h.record()]), crits=fields_only(), ctx=h.context(grants=(), decisions=()),
                  grants=h.tree(), pep_log=[allow(), submit])
        self.assertEqual(set(h.statuses(r).values()), {"verified"}, h.reasons(r))
        self.assertEqual(h.az(r), WITHIN, r.report.authorization.findings)


class R3_06(unittest.TestCase):
    def crits(self):
        return fields_only() + [{"criterion_id": "one", "kind": "count_equals", "source_id": h.SOURCE,
                                 "selector": V100, "expected_count": 1},
                                {"criterion_id": "none", "kind": "record_absent", "source_id": h.SOURCE,
                                 "selector": V100}]

    def over_cap_and_over_budget(self, own, log):
        """More grants than the verifier follows (2 > 1) and more V-100 records, old and new, than
        one read may hold: the reviewer's A06d."""
        flood = [h.record(po_id=f"PO-{i:06d}", stamped_grant_id=h.OTHER_GRANT, stamped_task_id="task-9999")
                 for i in range(500, 530)]
        src = h.source(own + flood, max_records=10)
        return h.run(src, crits=self.crits(), ctx=h.context(grants=(), decisions=()), grants=h.tree(), pep_log=log,
                     config=h.config(max_grant_tree=1)), src

    def test_fa_contradicted_stays_contradicted_where_the_contradicting_record_was_read(self):
        own = [h.record(), h.record(po_id="PO-000002", status="draft", total_minor=99999)]
        r, src = self.over_cap_and_over_budget(own, [allow(), allow("PO-000002", "dec-0002", total=99999)])
        got = {c: (h.statuses(r)[c], h.reasons(r)[c]) for c in h.statuses(r)}
        self.assertEqual(got["one"], ("contradicted", rc.COUNT_MISMATCH), got)
        self.assertEqual(got["submitted"], ("contradicted", rc.FIELD_VALUE_MISMATCH), got)
        self.assertEqual(got["total"], ("contradicted", rc.FIELD_VALUE_MISMATCH), got)
        self.assertEqual(got["range"], ("contradicted", rc.FIELD_OUT_OF_RANGE), got)
        self.assertEqual(got["none"], ("contradicted", rc.RECORD_PRESENT_BUT_MUST_BE_ABSENT), got)
        self.assertEqual(got["exists"][0], NE, "a partial read never verifies")
        self.assertIn({"collection": h.COLL, "where": {"po_id": "PO-000002"}}, [
            {k: v for k, v in q.items() if k != "consistency"} for q in src.calls])
        self.assertIn("named by", h.by_id(r)["one"].scope)
        self.assertNotEqual(h.az(r), WITHIN)
        h.assert_valid_report(self, r)

    def test_fa_honest_work_in_the_same_situation_is_not_verified_from_a_partial_read(self):
        r, _ = self.over_cap_and_over_budget([h.record()], [allow()])
        got = h.statuses(r)
        self.assertEqual(got.pop("none"), "contradicted")          # the one order is there, and was read
        self.assertEqual(set(got.values()), {NE}, h.reasons(r))

    def test_fa_a_record_named_by_the_log_that_is_not_this_tasks_contradicts_nothing(self):
        other = h.record(po_id="PO-000002", status="draft", stamped_grant_id=h.OTHER_GRANT, stamped_task_id="task-9999")
        r, _ = self.over_cap_and_over_budget([h.record(), other], [allow(), allow("PO-000002", "dec-0002")])
        got = h.statuses(r)
        self.assertEqual(got.pop("none"), "contradicted")          # by the task's own order, not the other one
        self.assertEqual(set(got.values()), {NE}, h.reasons(r))

    def test_an_incomplete_decision_log_accuses_nobody(self):
        """B09: honest work, the log could not be read whole."""
        for mode in ("incomplete", "error", "over_budget"):
            with self.subTest(mode=mode):
                r = h.run(h.source([h.record()]), crits=fields_only(), ctx=h.context(grants=(), decisions=()),
                          grants=h.tree(), decision_source=h.decision_source([allow()], mode=mode))
                self.assertEqual(h.az(r), NE)
                found = h.findings(r)
                self.assertIn(rc.AZ_DECISION_LOG_INCOMPLETE, found)
                for accusing in (rc.AZ_NO_ALLOWED_DECISION, rc.AZ_WRITE_WITHOUT_ALLOW_DECISION,
                                 rc.AZ_WRITE_JOIN_NOT_POSSIBLE):
                    self.assertNotIn(accusing, found, r.report.authorization.findings)
                text = " ".join(r.report.authorization.findings)
                self.assertIn("not judged", text)

    def test_a_complete_log_still_accuses(self):
        r = h.run(h.source([h.record()]), crits=fields_only(), ctx=h.context(grants=(), decisions=()),
                  grants=h.tree(), pep_log=[])
        self.assertIn(rc.AZ_NO_ALLOWED_DECISION, h.findings(r))
        self.assertIn(rc.AZ_WRITE_WITHOUT_ALLOW_DECISION, h.findings(r))


# --------------------------------------------------------------------------- the real stack

class ActsAfterFirstRead:
    """The real authorization server's audit view; `act()` runs once, right after the verifier's
    first grant read returned and before anything else is read."""
    source_class = aa.EvidenceSourceClass.AUTHORIZATION_SERVER

    def __init__(self, inner, act):
        self.source_id, self._inner, self._act, self.reads = inner.source_id, inner, act, 0

    def fetch(self, query):
        result = self._inner.fetch(query)
        if query.get("collection") == "grants":
            self.reads += 1
            if self.reads == 1:
                self._act()
        return result


class RealStackLateGrant(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = rs.RealStack()
        cls.addClassCleanup(cls.stack.tb.stop)

    def fields_only(self, task, started):
        sel = {"collection": rs.COLL, "match": {"vendor_id": "V-100"}}
        crits = [
            {"criterion_id": "exists", "kind": "record_exists", "source_id": rs.SOURCE, "selector": sel},
            {"criterion_id": "submitted", "kind": "field_equals", "source_id": rs.SOURCE, "selector": sel,
             "field": "status", "expected": "submitted"},
            {"criterion_id": "total", "kind": "field_equals", "source_id": rs.SOURCE, "selector": sel,
             "field": "total_minor", "expected": 45000},
            {"criterion_id": "range", "kind": "field_in_range", "source_id": rs.SOURCE, "selector": sel,
             "field": "total_minor", "max": 50000}]
        return aa.TaskIntent.from_dict({"task_id": task, "requester": {"principal_id": "requester-1", "kind": "human"},
                                        "created_at": started, "acceptance_criteria": crits})

    def run_case(self, tag, *, busy):
        s, tb = self.stack, self.stack.tb
        task, started = rs.new_task(tag), aa.utc_now()
        work = s.honest(task, max_calls=4)
        if busy:
            s.seed_unrelated(40, tag=tag)                 # other tasks' changes inside this task's window
        late = {}

        def act():
            g = s.mint("worker-ts", {"task_id": task, "delegate": "worker-ts", "audience": rs.PEP,
                                     "permitted_actions": work["child"]["permitted_actions"], "ttl_s": 30,
                                     "parent_grant_id": work["child"]["grant_id"], "max_calls": 1})
            err, out = s.create(s.token("worker-ts", g["grant_id"]), "late-" + task, total=99999)
            assert not err, out
            late.update(grant=g["grant_id"], po=out["purchase_order"])

        intent = self.fields_only(task, started)
        registry = IntentRegistry()
        registry.register(intent)
        grants = ActsAfterFirstRead(HttpGrantSource("authz-audit", tb.authz_url, "verifier",
                                                    tb.client_secrets["verifier"]), act)
        engine = VerificationEngine(
            registry, [HttpAuditSource(rs.SOURCE, tb.erp_audit_url, tb.erp_audit_token,
                                       **({"page_limit": 5, "max_pages": 2} if busy else {}))],
            grant_source=grants,
            decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token,
                                                 pep_id=rs.PEP)],
            verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
            config=EngineConfig(write_actions=rs.WRITES, expected_pep_id=rs.PEP))
        result = engine.verify(VerificationContext(task_id=task, observations=(), started_at=started,
                                                   completed_at=aa.utc_now()))
        aa.validate(result.report.to_dict(), "AssuranceReport")
        return result, late, grants

    def check(self, result, late, grants):
        self.assertTrue(late, "the worker did not act")
        asked = [e.retrieval.query.get("stamped_grant_id") for e in result.evidence]
        self.assertIn(late["grant"], asked, "the late grant's records were never read")
        as_ofs = [r.scope.split("as_of=")[1].split(";")[0] for r in result.report.outcome.results]
        self.assertLess(late["po"]["created_at"], min(as_ofs), "the order existed before every record read")
        wrong = [c for c in ("submitted", "total", "range") if rs.statuses(result)[c] == "verified"]
        self.assertEqual(wrong, [], (rs.statuses(result), rs.reasons(result)))
        # written after the verifier began: outside the window, never evidence for the task
        self.assertEqual(rs.reasons(result)["submitted"], rc.RECORD_POSTDATES_TASK_WINDOW)
        self.assertNotEqual(rs.az(result), WITHIN)
        self.assertEqual(grants.reads, 3)

    def test_fa_a05c_late_grant_and_a_field_only_intent(self):
        self.check(*self.run_case("a05c", busy=False))

    def test_fa_a05d_late_grant_field_only_intent_and_a_busy_erp(self):
        result, late, grants = self.run_case("a05d", busy=True)
        self.assertIn("unlisted_grant_check_not_performed", rs.codes(result))
        self.check(result, late, grants)


if __name__ == "__main__":
    unittest.main()
