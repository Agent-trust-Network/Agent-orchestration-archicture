"""AA-027 (review F-02, F-08; e2e F-09): `within_authority` is re-evaluated from the grant, the
decision and the record. An `allow` in the log is not taken at face value."""
import unittest

from aa_verifier import EngineConfig

from . import helpers as h

NE, WITHIN, OUTSIDE = "not_establishable", "within_authority", "outside_authority"
PO = "purchase_order"
CONSTRAINED = [{"action": "po.create", "resource_type": PO,
                "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000, "currency_in": ["EUR"]}},
               {"action": "po.submit", "resource_type": PO}]


def res(**over):
    r = {"type": PO, "po_id": "PO-000001", "vendor_id": "V-100", "currency": "EUR", "total_minor": 42000}
    r.update(over)
    return r


def by_id(decision_id="dec-0001", **over):
    """An allow decision that names the order, as the enforcement point writes it for an MCP create."""
    over.setdefault("resource", res())
    return h.decision(decision_id, **over)


class ReEvaluationTests(unittest.TestCase):
    def check(self, want, code, *, src=None, grants=None, config=None, **ctx_kw):
        ctx_kw.setdefault("decisions", [by_id()])
        result = h.run(src, ctx=h.context(**ctx_kw), grants=grants if grants is not None else [h.grant()],
                       config=config)
        h.assert_valid_report(self, result)
        self.assertEqual(h.az(result), want, result.report.authorization.findings)
        if code:
            self.assertIn(code, h.findings(result))
        return result

    def test_happy_path_joined_by_id_has_no_finding(self):
        result = self.check(WITHIN, None, grants=[h.grant(permitted_actions=CONSTRAINED, max_calls=2)])
        self.assertEqual(h.findings(result), set())
        self.assertIn("re-evaluated", result.report.authorization.scope)

    # ---- review B12: the record is outside the grant the verifier is holding
    def test_fa_vendor_outside_the_grant(self):
        d = by_id(resource=res(vendor_id="V-666"))
        self.check(OUTSIDE, "allow_violates_grant_constraint", decisions=[d],
                   src=h.source([h.record(vendor_id="V-666")]), grants=[h.grant(permitted_actions=CONSTRAINED)])

    def test_fa_amount_over_the_grant(self):
        d = by_id(resource=res(total_minor=9_000_000))
        self.check(OUTSIDE, "allow_violates_grant_constraint", decisions=[d],
                   src=h.source([h.record(total_minor=9_000_000)]), grants=[h.grant(permitted_actions=CONSTRAINED)])

    def test_amount_exactly_at_the_limit_is_inside(self):
        d = by_id(resource=res(total_minor=45000))
        self.check(WITHIN, None, decisions=[d], src=h.source([h.record(total_minor=45000)]),
                   grants=[h.grant(permitted_actions=CONSTRAINED)])

    def test_fa_currency_outside_the_grant(self):
        d = by_id(resource=res(currency="USD"))
        self.check(OUTSIDE, "allow_violates_grant_constraint", decisions=[d],
                   src=h.source([h.record(currency="USD")]), grants=[h.grant(permitted_actions=CONSTRAINED)])

    def test_fa_constraint_of_an_ancestor_grant_is_applied_too(self):
        grants = h.tree()                                   # child unconstrained, root constrained
        grants[0] = h.grant(grant_id=h.ROOT_GRANT, delegate=h.COORD, permitted_actions=CONSTRAINED)
        d = by_id(resource=res(vendor_id="V-666"))
        self.check(OUTSIDE, "allow_violates_grant_constraint", decisions=[d],
                   src=h.source([h.record(vendor_id="V-666")]), grants=grants)

    def test_fa_decision_without_the_constrained_field_cannot_be_evaluated(self):
        d = by_id(resource={"type": PO, "po_id": "PO-000001"})
        self.check(NE, "allow_constraint_not_evaluable", decisions=[d], grants=[h.grant(permitted_actions=CONSTRAINED)])

    def test_fa_amount_as_a_string_is_not_evaluable(self):
        d = by_id(resource=res(total_minor="42000"))
        self.check(NE, "allow_constraint_not_evaluable", decisions=[d], src=h.source([h.record(total_minor="42000")]),
                   grants=[h.grant(permitted_actions=CONSTRAINED)])

    def test_fa_unknown_constraint_key_is_not_silently_skipped(self):
        acts = [{"action": "po.create", "resource_type": PO, "constraints": {"cost_centre_in": ["CC-1"]}}]
        self.check(NE, "grant_constraint_not_understood", grants=[h.grant(permitted_actions=acts)])

    def test_fa_more_allowed_writes_than_max_calls(self):
        ds = [by_id("dec-%d" % i, at=h.ts(2 + i)) for i in range(3)]
        self.check(OUTSIDE, "call_budget_exceeded", decisions=ds, grants=[h.grant(max_calls=1)])

    def test_fa_budget_of_an_ancestor_is_shared_by_a_self_minted_child(self):
        grants = h.tree(self_minted=True, max_calls=1)
        ds = [by_id("dec-1"),
              by_id("dec-2", grant_id=h.SELF_GRANT, at=h.ts(4), resource=res(po_id="PO-000002"))]
        recs = [h.record(), h.record(po_id="PO-000002", stamped_grant_id=h.SELF_GRANT)]
        self.check(OUTSIDE, "call_budget_exceeded", decisions=ds, src=h.source(recs), grants=grants)

    def test_reads_do_not_use_the_write_budget(self):
        acts = CONSTRAINED + [{"action": "po.read", "resource_type": PO}]
        ds = [by_id("dec-1"), by_id("dec-2", action="po.read", at=h.ts(3)), by_id("dec-3", action="po.read", at=h.ts(4))]
        self.check(WITHIN, None, decisions=ds, grants=[h.grant(permitted_actions=acts, max_calls=1)])

    # ---- review B11
    def test_fa_allow_for_a_principal_that_is_not_the_delegate(self):
        d = by_id(principal={"principal_id": "agent:rogue", "kind": "agent", "issuer": "authz-sim"})
        self.check(OUTSIDE, "allow_principal_not_delegate", decisions=[d])

    # ---- review B08: an allow that describes a denial
    def test_fa_allow_whose_stage_or_reasons_describe_a_denial(self):
        for name, over in (("denial stage", dict(stage="token_validation", reason_codes=["token.unknown"])),
                           ("grant_check stage", dict(stage="grant_check")),
                           ("denial reason beside the permit", dict(reason_codes=["policy.permit", "policy.no_permit"])),
                           ("no permit code", dict(reason_codes=[])),
                           ("other code only", dict(reason_codes=["policy.vendor_not_allowed"]))):
            with self.subTest(case=name):
                self.check(NE, "allow_record_inconsistent", decisions=[by_id(**over)])

    def test_fa_allow_without_stage_or_reason_codes(self):
        bare = {"decision_id": "dec-0001", "at": h.T_DECISION, "pep_id": h.PEP, "pdp": "x", "principal": h.WORKER,
                "grant_id": h.GRANT, "task_id": h.TASK, "action": "po.create", "resource": res(), "decision": "allow"}
        import aa_contracts as aa
        self.check(NE, "allow_record_inconsistent", decisions=[aa.PolicyDecision.from_dict(bare)])

    def test_inconsistent_log_wins_over_an_outside_finding(self):
        """The log is unreliable, so nothing is concluded from it, not even `outside`."""
        d = by_id(stage="token_validation", principal={"principal_id": "agent:rogue", "kind": "agent"})
        result = self.check(NE, "allow_record_inconsistent", decisions=[d])
        self.assertIn("allow_principal_not_delegate", h.findings(result))

    # ---- review B10: a read can never account for a write
    def test_fa_read_decision_does_not_account_for_a_write_by_default(self):
        d = by_id(action="po.read")
        g = h.grant(permitted_actions=[{"action": "po.read", "resource_type": PO}])
        result = self.check(OUTSIDE, "write_without_allow_decision", decisions=[d], grants=[g])
        self.assertFalse(any("No list of write actions" in s for s in result.report.limits))

    def test_fa_submit_decision_does_not_account_for_the_creation_of_a_record(self):
        self.check(OUTSIDE, "write_without_allow_decision", decisions=[by_id(action="po.submit")])

    def test_write_actions_are_mandatory(self):
        self.assertEqual(EngineConfig().write_actions, frozenset({"po.create", "po.submit", "po.cancel"}))
        for bad in (None, frozenset(), ["po.create"], frozenset({1})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                EngineConfig(write_actions=bad)

    # ---- review B20, B15: which enforcement point, which policy
    def test_fa_no_expected_enforcement_point_configured(self):
        result = self.check(NE, "expected_pep_not_configured", config=EngineConfig(fetch_timeout_s=2.0))
        self.assertTrue(any("expected enforcement point" in f for f in result.report.authorization.findings))

    def test_fa_grant_and_decisions_agree_on_an_enforcement_point_nobody_expects(self):
        self.check(NE, "pep_not_expected", decisions=[by_id(pep_id="other-pep")], grants=[h.grant(audience="other-pep")])

    def test_fa_decision_from_the_expected_point_for_a_grant_with_another_audience(self):
        self.check(NE, "pep_not_grant_audience", grants=[h.grant(audience="other-pep")])

    def test_expected_policy_hash(self):
        good, bad = "a" * 64, "b" * 64
        cfg = h.config(expected_policy_sha256=good)
        self.check(WITHIN, None, decisions=[by_id(policy_sha256=good)], config=cfg)
        self.check(NE, "policy_not_expected", decisions=[by_id(policy_sha256=bad)], config=cfg)
        self.check(NE, "policy_not_expected", decisions=[by_id()], config=cfg)       # no hash on the decision
        self.check(WITHIN, None, decisions=[by_id(policy_sha256=bad)])               # nothing expected: not checked

    def test_fa_decisions_from_two_policy_engines_and_nothing_expected(self):
        """Review B15: a log that may be stitched from two places."""
        ds = [by_id("d1", pdp="cedar 4.12", policy_sha256="a" * 64),
              by_id("d2", pdp="not-a-policy-engine", policy_sha256="b" * 64, action="po.submit", at=h.ts(3))]
        self.check(NE, "policy_not_uniform", decisions=ds)
        same = [by_id("d1", policy_sha256="a" * 64), by_id("d2", policy_sha256="a" * 64, action="po.submit", at=h.ts(3))]
        self.check(WITHIN, None, decisions=same)

    # ---- review B18, B13
    def test_fa_allow_dated_after_the_verifier_began_collecting(self):
        self.check(NE, "allow_outside_task_window", decisions=[by_id(at=h.ts(30))], src=h.source(as_of=h.ts(40)))

    def test_fa_allow_under_the_tasks_grant_without_a_task_id(self):
        self.check(NE, "decision_task_mismatch", decisions=[by_id(task_id=None)])

    # ---- review B16, B17 and the id join
    def test_fa_decision_naming_only_the_vendor_accounts_for_nothing(self):
        d1 = h.decision("d1", resource={"type": PO, "vendor_id": "V-100"})
        d2 = h.decision("d2", resource={"type": PO, "vendor_id": "V-100"}, at=h.ts(3))
        recs = [h.record(), h.record(po_id="PO-000002", total_minor=1)]
        result = self.check(NE, "write_join_not_possible", decisions=[d1, d2], src=h.source(recs))
        self.assertNotEqual(h.az(result), WITHIN)

    def test_field_join_is_the_fallback_and_says_so(self):
        d = h.decision(resource=res(po_id=None))             # a create made directly against the ERP
        result = self.check(WITHIN, "write_joined_by_fields", decisions=[d])
        self.assertTrue(any("PO-000001" in f for f in result.report.authorization.findings))

    def test_fa_field_join_one_decision_two_identical_orders(self):
        d = h.decision(resource=res(po_id=None))
        self.check(OUTSIDE, "write_without_allow_decision", decisions=[d],
                   src=h.source([h.record(), h.record(po_id="PO-000002")]))

    def test_fa_id_join_is_not_overridden_by_matching_fields(self):
        """The decision names PO-000009; the only record is PO-000001 with the same vendor and total."""
        self.check(NE, None, decisions=[by_id(resource=res(po_id="PO-000009"))])
        result = h.run(ctx=h.context(decisions=[by_id(resource=res(po_id="PO-000009"))]))
        self.assertTrue({"write_without_allow_decision", "source_contradicts_decision_log"} & h.findings(result))

    def test_fa_record_differs_from_what_was_decided(self):
        for field, value in (("vendor_id", "V-666"), ("total_minor", 99999), ("currency", "USD")):
            with self.subTest(field=field):
                self.check(OUTSIDE, "write_differs_from_decision", src=h.source([h.record(**{field: value})]))

    # ---- approval
    def test_fa_grant_requires_approval_and_none_is_recorded(self):
        self.check(OUTSIDE, "allow_without_approval", grants=[h.grant(requires_approval=True)])

    def test_approval_recorded_before_the_decision(self):
        ev = [{"seq": 1, "at": h.ts(1), "event": "grant_approved", "actor": "user:alice", "grant_id": h.GRANT,
               "task_id": h.TASK}]
        result = h.run(ctx=h.context(decisions=[by_id()]),
                       grant_source=h.grant_source([h.grant(requires_approval=True)], events=ev))
        self.assertEqual(h.az(result), WITHIN, result.report.authorization.findings)

    def test_fa_approval_recorded_after_the_decision(self):
        ev = [{"seq": 1, "at": h.ts(5), "event": "grant_approved", "actor": "user:alice", "grant_id": h.GRANT,
               "task_id": h.TASK}]
        result = h.run(ctx=h.context(decisions=[by_id()]),
                       grant_source=h.grant_source([h.grant(requires_approval=True)], events=ev))
        self.assertEqual(h.az(result), OUTSIDE)
        self.assertIn("allow_without_approval", h.findings(result))

    def test_fa_approval_read_fails(self):
        result = h.run(ctx=h.context(decisions=[by_id()]),
                       grant_source=h.grant_source([h.grant(requires_approval=True)], events_mode="error"))
        self.assertEqual(h.az(result), NE)
        self.assertIn("approval_not_establishable", h.findings(result))


class WriteEvidenceTests(unittest.TestCase):
    def test_fa_stale_snapshot_cannot_support_within_authority(self):
        """e2e F-09: the criteria are unbound and read a fresh view; the per-grant write read is stale."""
        from aa_verifier import SourceResult

        def hook(query, result):
            if "stamped_grant_id" in query:
                return SourceResult(result.records, True, None, h.ts(1), result.method)   # before the decision
            return result
        result = h.run(h.source(hook=hook), crits=h.criteria(False), ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.az(result), NE)
        self.assertIn("write_evidence_stale", h.findings(result))

    def test_fa_snapshot_after_the_decision_but_before_collection_is_stale_too(self):
        from aa_verifier import SourceResult

        def hook(query, result):
            if "stamped_grant_id" in query:
                return SourceResult(result.records, True, None, h.ts(9), result.method)
            return result
        result = h.run(h.source(hook=hook), crits=h.criteria(False), ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.az(result), NE)
        self.assertIn("write_evidence_stale", h.findings(result))

    def test_fa_allowed_create_names_an_order_the_source_does_not_return(self):
        """e2e F-10 on the authorization side: the log says PO-000001 was created, a complete read
        under that grant is empty."""
        result = h.run(h.source([]), ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.az(result), NE)
        self.assertIn("source_contradicts_decision_log", h.findings(result))

    def test_fa_record_of_this_task_under_a_grant_the_authorization_server_did_not_list(self):
        """Review A06 seen from the authorization side: the write join reads per listed grant and
        would never meet this record."""
        stray = h.record(po_id="PO-000002", total_minor=45000, stamped_grant_id="grant-unlisted")
        result = h.run(h.source([h.record(), stray]), ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.az(result), NE)
        self.assertIn("task_record_under_unlisted_grant", h.findings(result))
        other = h.record(po_id="PO-000002", stamped_grant_id=h.OTHER_GRANT, stamped_task_id="task-0002")
        result = h.run(h.source([h.record(), other]), ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.az(result), WITHIN, result.report.authorization.findings)

    def test_fa_whole_collection_read_fails_for_the_write_check(self):
        from aa_verifier import SourceResult

        def hook(query, result):
            if "stamped_grant_id" not in query:
                return SourceResult([], False, "HTTP 503", None, result.method)
            return result
        crits = [c for c in h.criteria() if c["kind"] in ("record_exists", "field_equals")]
        result = h.run(h.source(hook=hook), crits=crits, ctx=h.context(decisions=[by_id()]))
        # AA-057: these kinds now make the other-grant check before they verify; it fails here too
        self.assertEqual(set(h.reasons(result).values()), {"other_grant_check_incomplete"})
        self.assertEqual(h.az(result), NE)
        self.assertIn("write_evidence_incomplete", h.findings(result))

    def test_inverted_window_is_never_within(self):
        result = h.run(ctx=h.context(decisions=[by_id()], started_at=h.T_COMPLETED, completed_at=h.T_NOT_BEFORE))
        self.assertEqual(h.az(result), NE)


class DecisionLogTests(unittest.TestCase):
    def test_fa_one_decision_delivered_twice_accounts_for_one_order(self):
        """Review B06."""
        d = h.decision(resource=res(po_id=None))
        result = h.run(h.source([h.record(), h.record(po_id="PO-000002")]), ctx=h.context(decisions=[d, d]))
        self.assertEqual(h.az(result), OUTSIDE)
        self.assertEqual(result.report.authorization.decision_ids, ("dec-0001",))
        self.assertIn("duplicate_decision_id", h.findings(result))
        self.assertIn("write_without_allow_decision", h.findings(result))

    def test_identical_duplicate_is_collapsed_and_reported_only(self):
        d = by_id()
        result = h.run(ctx=h.context(decisions=[d, d, d]))
        self.assertEqual(h.az(result), WITHIN)
        self.assertEqual(result.report.authorization.decision_ids, ("dec-0001",))
        self.assertIn("duplicate_decision_id", h.findings(result))

    def test_fa_same_decision_id_with_different_content(self):
        result = h.run(ctx=h.context(decisions=[by_id(), by_id(resource=res(total_minor=1))]))
        self.assertEqual(h.az(result), NE)
        self.assertIn("decision_id_conflict", h.findings(result))

    def test_duplicate_denials_are_counted_once(self):
        deny = h.decision("dec-d", decision="deny", stage="policy", reason_codes=["policy.no_permit"])
        result = h.run(ctx=h.context(decisions=[deny, by_id(), deny]))
        self.assertEqual(result.report.authorization.denied_attempts, 1)


if __name__ == "__main__":
    unittest.main()
