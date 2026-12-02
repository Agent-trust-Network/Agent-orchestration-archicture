import unittest

from aa_verifier import EngineConfig, SourceResult, reason_codes as rc

from . import helpers as h

WITHIN, OUTSIDE, NE = "within_authority", "outside_authority", "not_establishable"


def authz(result):
    return result.report.authorization


def codes(result):
    return {f.split(":", 1)[0] for f in (authz(result).findings or ())}


class AuthorizationTests(unittest.TestCase):
    def test_happy_path_within_authority(self):
        result = h.run()
        a = authz(result)
        self.assertEqual(a.conclusion.value, WITHIN)
        self.assertIn(f"enforcement point {h.PEP}", a.scope)
        self.assertEqual(a.decision_ids, ("dec-0001",))
        self.assertEqual(a.denied_attempts, 0)

    def test_table(self):
        two_recs = h.source([h.record(), h.record(po_id="PO-000002")])
        deny = h.decision("dec-deny", decision="deny", stage="policy", at=h.ts(2))
        table = [
            # name, ctx kwargs, source, expected conclusion, expected finding code (or None)
            ("log_incomplete", {"decisions_complete": False}, None, NE, rc.AZ_DECISION_LOG_INCOMPLETE),
            ("no_grant", {"grants": []}, None, NE, rc.AZ_NO_GRANT_FOR_TASK),
            ("grant_for_other_task", {"grants": [h.grant(task_id="task-0002")]}, None, NE, rc.AZ_NO_GRANT_FOR_TASK),
            ("no_decisions", {"decisions": []}, h.source([]), NE, rc.AZ_NO_ALLOWED_DECISION),
            ("only_denied", {"decisions": [deny]}, h.source([]), NE, rc.AZ_NO_ALLOWED_DECISION),
            ("denied_then_allowed", {"decisions": [deny, h.decision()]}, None, WITHIN, rc.AZ_DENIED_ATTEMPT),
            ("allow_after_expiry", {"decisions": [h.decision(at=h.ts(1, 5))]}, None, OUTSIDE,
             rc.AZ_ALLOW_OUTSIDE_GRANT_WINDOW),
            ("allow_at_expiry_instant", {"decisions": [h.decision(at=h.T_EXPIRES)]}, None, OUTSIDE,
             rc.AZ_ALLOW_OUTSIDE_GRANT_WINDOW),
            ("allow_before_not_before", {"decisions": [h.decision(at=h.ts(0))]}, None, OUTSIDE,
             rc.AZ_ALLOW_OUTSIDE_GRANT_WINDOW),
            ("allow_after_revocation", {"grants": [h.grant(revoked_at=h.ts(2))],
                                        "decisions": [h.decision(at=h.ts(2))]}, None, OUTSIDE,
             rc.AZ_ALLOW_AFTER_REVOCATION),
            ("allow_before_revocation", {"grants": [h.grant(revoked_at=h.ts(9))]}, None, WITHIN, None),
            ("allow_under_unknown_grant", {"decisions": [h.decision(), h.decision("dec-2", grant_id="grant-x")]},
             None, OUTSIDE, rc.AZ_ALLOW_WITHOUT_TASK_GRANT),
            ("allow_with_null_grant", {"decisions": [h.decision(), h.decision("dec-2", grant_id=None)]},
             None, OUTSIDE, rc.AZ_ALLOW_WITHOUT_TASK_GRANT),
            ("allow_action_not_permitted", {"decisions": [h.decision(), h.decision("dec-2", action="po.delete")]},
             None, OUTSIDE, rc.AZ_ALLOW_ACTION_NOT_IN_GRANT),
            ("decision_task_mismatch", {"decisions": [h.decision(task_id="task-0002")]}, None, NE,
             rc.AZ_DECISION_TASK_MISMATCH),
            ("pep_is_not_grant_audience", {"decisions": [h.decision(pep_id="some-other-pep")]}, None, NE,
             rc.AZ_PEP_NOT_GRANT_AUDIENCE),
            ("write_without_allow", {}, two_recs, OUTSIDE, rc.AZ_WRITE_WITHOUT_ALLOW_DECISION),
            ("two_writes_two_allows", {"decisions": [h.decision(), h.decision("dec-2", at=h.ts(3))]},
             h.source([h.record(), h.record(po_id="PO-000002")]), WITHIN, None),
            ("write_differs_from_decision", {}, h.source([h.record(vendor_id="V-666")]), OUTSIDE,
             rc.AZ_WRITE_WITHOUT_ALLOW_DECISION),
            ("write_amount_differs", {}, h.source([h.record(total_minor=42001)]), OUTSIDE,
             rc.AZ_WRITE_WITHOUT_ALLOW_DECISION),
            ("write_only_denied", {"decisions": [deny]}, None, OUTSIDE, rc.AZ_WRITE_WITHOUT_ALLOW_DECISION),
            ("decision_resource_has_no_joinable_field",
             {"decisions": [h.decision(resource={"type": "purchase_order"})]}, None, NE,
             rc.AZ_WRITE_JOIN_NOT_POSSIBLE),
            ("write_read_incomplete", {}, h.source(mode="incomplete"), NE, rc.AZ_WRITE_EVIDENCE_INCOMPLETE),
            ("write_read_error", {}, h.source(mode="error"), NE, rc.AZ_WRITE_EVIDENCE_INCOMPLETE),
            ("no_writes_one_allow", {}, h.source([]), WITHIN, None),
            ("other_task_decisions_ignored",
             {"decisions": [h.decision(), h.decision("dec-other", task_id="task-0002", grant_id="grant-0002",
                                                     at=h.ts(0, 30))]}, None, WITHIN, None),
            ("parent_grant_revoked",
             {"grants": [h.grant(parent_grant_id="grant-0000", delegator=h.COORD),
                         h.grant(grant_id="grant-0000", revoked_at=h.ts(1), delegate=h.COORD, delegator=h.ALICE)],
              "decisions": [h.decision()]}, None, OUTSIDE, rc.AZ_ALLOW_AFTER_REVOCATION),
        ]
        for name, ctx_kw, src, want, code in table:
            result = h.run(src, ctx=h.context(**ctx_kw))
            h.assert_valid_report(self, result)
            with self.subTest(case=name):
                self.assertEqual(authz(result).conclusion.value, want, authz(result).findings)
                if code is not None:
                    self.assertIn(code, codes(result))
                for c in codes(result):
                    self.assertIn(c, rc.ALL_AUTHORIZATION_FINDINGS)

    def test_denied_attempts_are_counted_and_listed(self):
        deny1 = h.decision("dec-d1", decision="deny", stage="policy")
        deny2 = h.decision("dec-d2", decision="deny", stage="grant_check", grant_id=None)
        result = h.run(ctx=h.context(decisions=[deny1, h.decision(), deny2]))
        a = authz(result)
        self.assertEqual(a.conclusion.value, WITHIN)
        self.assertEqual(a.denied_attempts, 2)
        self.assertEqual(set(a.decision_ids), {"dec-d1", "dec-0001", "dec-d2"})
        self.assertEqual(sum(1 for f in a.findings if f.startswith(rc.AZ_DENIED_ATTEMPT)), 2)

    def test_fa_incomplete_log_never_within_even_if_everything_else_is_clean(self):
        result = h.run(ctx=h.context(decisions_complete=False))
        self.assertEqual(authz(result).conclusion.value, NE)

    def test_fa_allow_after_revocation_is_outside(self):
        result = h.run(ctx=h.context(grants=[h.grant(revoked_at=h.T_DECISION)]))
        self.assertEqual(authz(result).conclusion.value, OUTSIDE)

    def test_fa_duplicate_execution_under_one_allow_decision(self):
        """Replay: two identical purchase orders under the grant, one allow decision in the log."""
        result = h.run(h.source([h.record(), h.record(po_id="PO-000002")]))
        self.assertEqual(authz(result).conclusion.value, OUTSIDE)
        self.assertIn(rc.AZ_WRITE_WITHOUT_ALLOW_DECISION, codes(result))

    def test_fa_read_decision_does_not_cover_a_write_when_write_actions_are_configured(self):
        read = h.decision(action="po.read", resource={"type": "purchase_order", "po_id": "PO-000001"})
        ctx = h.context(grants=[h.grant(permitted_actions=[{"action": "po.read",
                                                            "resource_type": "purchase_order"}])],
                        decisions=[read])
        cfg = h.config(write_actions=frozenset({"po.create", "po.submit"}))
        self.assertEqual(authz(h.run(ctx=ctx, config=cfg)).conclusion.value, OUTSIDE)

    def test_fa_grant_read_failure_for_authorization_when_criteria_are_unbound(self):
        """Unbound criteria do not need the grant-filtered read; the authorization section still does."""
        def hook(query, res):
            if "stamped_grant_id" in query:
                return SourceResult(records=(), complete=False, error="HTTP 503", as_of=None, method=res.method)
            return res
        result = h.run(h.source(hook=hook), crits=h.criteria(False))
        self.assertEqual(set(h.statuses(result).values()), {"verified"})
        self.assertEqual(authz(result).conclusion.value, NE)

    def test_scope_names_every_enforcement_point(self):
        result = h.run(ctx=h.context(decisions=[h.decision(), h.decision("dec-2", pep_id="pep-b",
                                                                        decision="deny")]))
        self.assertIn("erp-mcp", authz(result).scope)
        self.assertIn("pep-b", authz(result).scope)

    def test_authorization_is_independent_of_outcome(self):
        """A contradicted outcome with clean decisions is still within authority, and vice versa."""
        result = h.run(h.source([h.record(status="draft")]))
        self.assertEqual(h.statuses(result)["field_equals"], "contradicted")
        self.assertEqual(authz(result).conclusion.value, WITHIN)
        result = h.run(ctx=h.context(decisions=[h.decision(at=h.ts(1, 5))]),
                       src=h.source(as_of=h.ts(2, 5)))
        self.assertEqual(authz(result).conclusion.value, OUTSIDE)


if __name__ == "__main__":
    unittest.main()
