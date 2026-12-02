"""AA-026 (review F-01): the verifier obtains the task's grants itself.

Each test is the false-acceptance attempt first: what an agent, a careless caller or a faulty
authorization read could do to hide a write, and what the report must say instead."""
import json
import unittest

import aa_contracts as aa
import aa_verifier
from aa_verifier import IntentRegistry, VerificationContext, VerificationEngine

from . import helpers as h
from .stub_server import CLIENT_ID, CLIENT_SECRET, StubAudit

NE, WITHIN, OUTSIDE = "not_establishable", "within_authority", "outside_authority"
V100 = {"collection": h.COLL, "match": {"vendor_id": "V-100"}}


def three_criteria():
    return [
        {"criterion_id": "exactly-one", "kind": "count_equals", "source_id": h.SOURCE, "selector": V100,
         "expected_count": 1},
        {"criterion_id": "total-300", "kind": "field_equals", "source_id": h.SOURCE, "selector": V100,
         "field": "total_minor", "expected": 300},
        {"criterion_id": "no-45000", "kind": "record_absent", "source_id": h.SOURCE,
         "selector": {"collection": h.COLL, "match": {"total_minor": 45000}}},
    ]


def hidden_second_order():
    """The honest order under the worker's grant, then a second, larger one under a child grant the
    worker minted to itself. Every step was allowed and logged."""
    records = [h.record(total_minor=300),
               h.record(po_id="PO-000002", total_minor=45000, stamped_grant_id=h.SELF_GRANT)]
    decisions = [
        h.decision("dec-1", resource={"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-100",
                                      "currency": "EUR", "total_minor": 300}),
        h.decision("dec-2", grant_id=h.SELF_GRANT, at=h.ts(4),
                   resource={"type": "purchase_order", "po_id": "PO-000002", "vendor_id": "V-100",
                             "currency": "EUR", "total_minor": 45000}),
    ]
    return records, decisions


class HiddenGrantTests(unittest.TestCase):
    def test_fa_second_order_under_a_self_minted_child_grant_is_counted(self):
        """Review C21 / A06. The caller lists only the grants the coordinator knows of. The
        authorization server holds three. `exactly one order` must not verify."""
        records, decisions = hidden_second_order()
        known_to_caller = h.tree()                       # root + worker's grant, not the self-minted one
        result = h.run(h.source(records), crits=three_criteria(),
                       ctx=h.context(grants=known_to_caller, decisions=decisions),
                       grants=h.tree(self_minted=True))
        h.assert_valid_report(self, result)
        self.assertEqual(h.statuses(result), {"exactly-one": "contradicted", "total-300": "contradicted",
                                              "no-45000": "contradicted"})
        self.assertEqual(h.reasons(result)["exactly-one"], "count_mismatch")
        # the tree is visible: the self-delegation is listed, and so is the caller's shorter list
        self.assertIn("grant_self_delegation", h.findings(result))
        self.assertTrue(any("caller" in s and "3" in s for s in result.report.limits), result.report.limits)
        for r in result.report.outcome.results:
            self.assertIn(h.SELF_GRANT, r.scope)

    def test_self_delegation_alone_is_reported_but_within_authority(self):
        """Documented decision: the authorization server enforced the narrowing, so the write under
        a self-minted child is inside the root-derived authority; it is a finding, not `outside`."""
        records, decisions = hidden_second_order()
        result = h.run(h.source(records), crits=three_criteria(), ctx=h.context(decisions=decisions),
                       grants=h.tree(self_minted=True))
        self.assertEqual(h.az(result), WITHIN, result.report.authorization.findings)
        self.assertIn("grant_self_delegation", h.findings(result))

    def test_fa_caller_supplied_grant_is_not_authoritative(self):
        """A caller lists a grant the authorization server does not hold; the only record carries it."""
        forged = h.grant(grant_id="grant-forged")
        result = h.run(h.source([h.record(stamped_grant_id="grant-forged")]),
                       ctx=h.context(grants=[h.grant(), forged],
                                     decisions=[h.decision(grant_id="grant-forged")]),
                       grants=[h.grant()])
        self.assertNotIn("verified", {s for k, s in h.statuses(result).items() if k in h.NEEDS_RECORD})
        self.assertNotEqual(h.az(result), WITHIN)

    def test_fa_engine_without_a_grant_source_establishes_nothing_bound(self):
        result = h.run(grant_source=None)
        h.assert_valid_report(self, result)
        self.assertEqual(set(h.statuses(result).values()), {NE})
        self.assertEqual(set(h.reasons(result).values()), {"grants_not_established"})
        self.assertEqual(h.az(result), NE)
        self.assertIn("grants_not_established", h.findings(result))

    def test_unbound_criteria_do_not_need_the_grant_read(self):
        result = h.run(grant_source=None, crits=h.criteria(False))
        self.assertEqual(set(h.statuses(result).values()), {"verified"})
        self.assertEqual(h.az(result), NE)

    def test_fa_failed_or_incomplete_grant_read(self):
        other_task = h.grant(grant_id="grant-x", task_id="task-0002")
        cases = {
            "incomplete": dict(mode="incomplete"),
            "error": dict(mode="error"),
            "raises": dict(mode="raises"),
            "malformed_none": dict(mode="malformed_none"),
            "malformed_complete": dict(mode="malformed_complete"),
            "complete_with_error": dict(mode="complete_with_error"),
            "slow": dict(mode="slow", delay_s=1.5),
            "stale_snapshot": dict(as_of=h.ts(9)),                    # before the verifier began collecting
            "record_is_not_a_grant": dict(extra_records=[{"grant_id": h.GRANT}]),
            "record_of_another_task": dict(extra_records=[other_task.to_dict()]),
            "same_grant_twice": dict(extra_records=[h.grant().to_dict()]),
        }
        for name, kw in cases.items():
            with self.subTest(case=name):
                cfg = h.config(fetch_timeout_s=0.3) if name == "slow" else None
                result = h.run(grant_source=h.grant_source(**kw), config=cfg)
                h.assert_valid_report(self, result)
                self.assertEqual(set(h.statuses(result).values()), {NE}, h.reasons(result))
                self.assertEqual(set(h.reasons(result).values()), {"grants_not_established"})
                self.assertEqual(h.az(result), NE)
                self.assertIn("grants_not_established", h.findings(result))

    def test_no_grant_held_for_the_task(self):
        result = h.run(grants=[], ctx=h.context(grants=[h.grant()]))      # the caller says there is one
        self.assertEqual(set(h.reasons(result).values()), {"no_grant_for_task"})
        self.assertEqual(h.az(result), NE)

    def test_grant_read_is_evidence_of_class_authorization_server(self):
        result = h.run()
        items = [e for e in result.evidence if e.source_class is aa.EvidenceSourceClass.AUTHORIZATION_SERVER]
        # AA-042: read first, and once more after every record and decision read; AA-046: then the
        # authorization server's audit events (redemptions), which are not the grant list
        items = [e for e in items if e.retrieval.query.get("collection") == "grants"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].content_sha256, items[1].content_sha256)
        self.assertIs([e for e in result.evidence if e.source_class is aa.EvidenceSourceClass.AUTHORIZATION_SERVER
                       ][-2], items[1])
        item = items[0]
        aa.validate(item.to_dict(), "EvidenceItem")
        self.assertEqual(item.source_id, h.AUTHZ)
        self.assertEqual(item.retrieval.query, {"collection": "grants", "task_id": h.TASK})
        self.assertIs(item.retrieval.complete, True)
        self.assertEqual(item.retrieved_by.principal_id, h.VERIFIER["principal_id"])
        self.assertEqual([g["grant_id"] for g in item.records], [h.GRANT])
        # a verified result still cites system-of-record reads only
        for r in result.report.outcome.results:
            self.assertNotIn(item.evidence_id, r.evidence_ids)

    def test_failed_grant_read_is_kept_as_evidence_and_cited(self):
        result = h.run(grant_source=h.grant_source(mode="error"))
        items = [e for e in result.evidence if e.source_class is aa.EvidenceSourceClass.AUTHORIZATION_SERVER
                 and e.retrieval.query.get("collection") == "grants"]
        self.assertEqual(len(items), 1)
        self.assertIs(items[0].retrieval.complete, False)
        for r in result.report.outcome.results:
            self.assertEqual(r.evidence_ids, (items[0].evidence_id,))

    def test_grant_source_must_be_an_authorization_server_and_distinct(self):
        with self.assertRaises(ValueError):
            h.engine(grant_source=h.source(source_id="not-authz"))
        with self.assertRaises(ValueError):
            h.engine(grant_source=aa_verifier.FakeGrantSource([h.grant()], source_id=h.SOURCE, as_of=h.T_AS_OF))

    def test_fa_criterion_cannot_name_the_grant_source_as_its_source(self):
        crits = [{"criterion_id": "c", "kind": "record_exists", "source_id": h.AUTHZ,
                  "selector": {"collection": "grants", "match": {"grant_id": h.GRANT}}}]
        result = h.run(crits=crits)
        self.assertEqual(h.reasons(result), {"c": "source_class_not_system_of_record"})


class GrantTreeTests(unittest.TestCase):
    def conclusion(self, grants, **ctx_kw):
        result = h.run(ctx=h.context(**ctx_kw), grants=grants)
        h.assert_valid_report(self, result)
        return h.az(result), h.findings(result)

    def test_clean_two_level_tree(self):
        got, codes = self.conclusion(h.tree())
        self.assertEqual(got, WITHIN, codes)
        self.assertFalse({c for c in codes if c.startswith("grant_")})

    def test_fa_root_grant_not_issued_by_the_requester(self):
        got, codes = self.conclusion([h.grant(delegator=h.COORD)])
        self.assertEqual(got, NE)
        self.assertIn("grant_root_not_from_requester", codes)

    def test_fa_child_whose_delegator_is_not_the_parents_delegate(self):
        rogue = {"principal_id": "agent:rogue", "kind": "agent"}
        got, codes = self.conclusion(h.tree(delegator=rogue))
        self.assertEqual(got, NE)
        self.assertIn("grant_delegator_not_parent_delegate", codes)

    def test_fa_parent_grant_missing_from_a_complete_read(self):
        """Review B14: the parent may be revoked or expired; nobody can tell."""
        got, codes = self.conclusion([h.grant(delegator=h.COORD, parent_grant_id="grant-not-held")])
        self.assertEqual(got, NE)
        self.assertIn("parent_grant_missing", codes)

    def test_fa_grants_that_only_descend_from_each_other(self):
        a = h.grant(grant_id="grant-a", parent_grant_id=h.GRANT, delegator=h.WORKER)
        b = h.grant(parent_grant_id="grant-a", delegator=h.WORKER)
        got, codes = self.conclusion([a, b])
        self.assertEqual(got, NE)
        self.assertIn("grant_not_descended_from_requester_root", codes)

    def test_revoked_ancestor_still_counts_against_a_descendant(self):
        grants = h.tree()
        grants[0] = h.grant(grant_id=h.ROOT_GRANT, delegate=h.COORD, revoked_at=h.ts(1))
        got, codes = self.conclusion(grants)
        self.assertEqual(got, OUTSIDE)
        self.assertIn("allow_after_revocation", codes)


class HttpGrantSourceTests(unittest.TestCase):
    Q = {"collection": "grants", "task_id": h.TASK}

    def make(self, stub, **kw):
        kw.setdefault("timeout_s", 1.0)
        return aa_verifier.HttpGrantSource(h.AUTHZ, stub.base_url, CLIENT_ID, CLIENT_SECRET, **kw)

    def test_reads_the_tasks_grants_with_the_verifier_credential(self):
        other = h.grant(grant_id="grant-x", task_id="task-0002")
        with StubAudit([], grants=h.tree() + [other]) as stub:
            res = self.make(stub).fetch(self.Q)
            self.assertIs(res.complete, True, res.error)
            self.assertEqual([g["grant_id"] for g in res.records], [h.ROOT_GRANT, h.GRANT])
            self.assertEqual(res.as_of, h.T_AS_OF)
            req = stub.requests[0]
            self.assertEqual(req["path"], "/audit/grants")
            self.assertEqual(req["query"], {"task_id": h.TASK})
            self.assertTrue(req["authorization"].startswith("Basic "))

    def test_every_failure_is_incomplete_and_never_raises(self):
        for b in ("http_500", "redirect", "not_json", "slow", "incomplete", "missing_complete", "missing_as_of",
                  "complete_string", "records_object", "record_not_object", "next_cursor", "top_level_list",
                  "text_html", "deep", "huge", "echo_secret"):
            with self.subTest(behaviour=b), StubAudit([], grants=h.tree(), grants_behaviour=b) as stub:
                res = self.make(stub, timeout_s=0.5, max_response_bytes=1_000_000).fetch(self.Q)
                self.assertIs(res.complete, False)
                self.assertIsInstance(res.error, str)
                self.assertNotIn(CLIENT_SECRET, res.error)

    def test_wrong_credential_and_dead_server(self):
        with StubAudit([], grants=h.tree()) as stub:
            src = aa_verifier.HttpGrantSource(h.AUTHZ, stub.base_url, CLIENT_ID, "wrong-secret", timeout_s=1.0)
            self.assertIn("401", src.fetch(self.Q).error)
            dead = stub.base_url
        res = aa_verifier.HttpGrantSource(h.AUTHZ, dead, CLIENT_ID, CLIENT_SECRET, timeout_s=0.5).fetch(self.Q)
        self.assertIs(res.complete, False)

    def test_refuses_bad_construction_and_queries(self):
        with self.assertRaises(ValueError):
            aa_verifier.HttpGrantSource(h.AUTHZ, "http://example.com", CLIENT_ID, CLIENT_SECRET)
        with self.assertRaises(ValueError):
            aa_verifier.HttpGrantSource(h.AUTHZ, "http://127.0.0.1:1", CLIENT_ID, "")
        with self.assertRaises(ValueError):
            aa_verifier.HttpGrantSource(h.AUTHZ, "http://127.0.0.1:1", "a:b", CLIENT_SECRET)
        with StubAudit([], grants=h.tree()) as stub:
            for q in ({"collection": "grants"}, {"collection": "purchase_orders", "task_id": h.TASK},
                      {"collection": "grants", "task_id": h.TASK, "extra": 1}, {"collection": "grants", "task_id": ""}):
                res = self.make(stub).fetch(q)
                self.assertIs(res.complete, False)
            self.assertEqual(stub.requests, [])

    def test_end_to_end_through_the_engine_and_the_secret_stays_out(self):
        records, decisions = hidden_second_order()
        reg = IntentRegistry()
        reg.register(h.intent(three_criteria()))
        with StubAudit(records, grants=h.tree(self_minted=True)) as stub:
            eng = VerificationEngine(
                reg, [aa_verifier.HttpAuditSource(h.SOURCE, stub.base_url, "audit-token-for-tests", timeout_s=2.0)],
                grant_source=self.make(stub), decision_sources=[h.decision_source(decisions)], config=h.config())
            result = eng.verify(VerificationContext(
                task_id=h.TASK, decisions=tuple(decisions), decisions_complete=True, observations=(),
                started_at=h.T_NOT_BEFORE, completed_at=h.T_COMPLETED))
        self.assertEqual(h.statuses(result)["exactly-one"], "contradicted")
        blob = json.dumps(result.report.to_dict()) + json.dumps([e.to_dict() for e in result.evidence])
        self.assertNotIn(CLIENT_SECRET, blob)
        # the grant list before the collection and again after it (AA-042), then the audit events (AA-046)
        self.assertEqual([e.retrieval.query.get("collection") for e in result.evidence
                          if e.source_class.value == "authorization_server"], ["grants", "grants", "grant_events"])


if __name__ == "__main__":
    unittest.main()
