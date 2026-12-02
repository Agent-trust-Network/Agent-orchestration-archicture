"""Refusal cases for child grants: wider on each dimension separately, and minted by a non-delegate.

Each case asserts the HTTP refusal, the audit entry, and that no grant was created.
"""
import unittest

from services.authz.tests.helpers import CREATE, READ, SUBMIT, AuthzCase


def create_with(**cons):
    return {"action": "po.create", "resource_type": "purchase_order", "constraints": cons}


class NarrowingRefusals(AuthzCase, unittest.TestCase):
    def assert_refused(self, dimension, **over):
        parent = over.pop("_parent", None) or self.root()
        before = len(self.as_("verifier", "GET", "/audit/grants")[1]["records"])
        status, out = self.child(parent["grant_id"], **over)
        self.assertEqual((status, out["error"]), (403, "not_narrower"), out)
        self.assertTrue(out["detail"].startswith(dimension + ":"), out["detail"])
        refusals = self.events("grant_refused")
        self.assertEqual(len(refusals), 1)
        self.assertEqual(refusals[0]["error"], "not_narrower")
        self.assertTrue(refusals[0]["detail"].startswith(dimension + ":"))
        self.assertEqual(len(self.as_("verifier", "GET", "/audit/grants")[1]["records"]), before)

    def test_extra_action(self):
        self.assert_refused("actions", permitted_actions=[SUBMIT, {"action": "po.cancel", "resource_type": "purchase_order"}])

    def test_same_action_other_resource_type(self):
        self.assert_refused("actions", permitted_actions=[{"action": "po.submit", "resource_type": "invoice"}])

    def test_vendor_added(self):
        self.assert_refused("constraints", permitted_actions=[create_with(vendor_in=["V-100", "V-999"], max_amount_minor=1)])

    def test_amount_raised_by_one(self):
        self.assert_refused("constraints", permitted_actions=[create_with(vendor_in=["V-100"], max_amount_minor=50001)])

    def test_constraint_dropped(self):
        self.assert_refused("constraints", permitted_actions=[create_with(vendor_in=["V-100"])])

    def test_all_constraints_dropped(self):
        self.assert_refused("constraints", permitted_actions=[{"action": "po.create", "resource_type": "purchase_order"}])

    def test_unknown_constraint_added(self):
        self.assert_refused("constraints", permitted_actions=[
            create_with(vendor_in=["V-100"], max_amount_minor=1, anything_goes=True)])

    def test_unknown_parent_constraint_changed(self):
        parent = self.root(permitted_actions=[create_with(vendor_in=["V-100"], region="EU")])
        self.assert_refused("constraints", _parent=parent,
                            permitted_actions=[create_with(vendor_in=["V-100"], region="US")])

    def test_max_calls_raised(self):
        self.assert_refused("max_calls", max_calls=6)

    def test_max_calls_dropped(self):
        self.assert_refused("max_calls", max_calls=...)

    def test_expiry_later_than_parent(self):
        self.assert_refused("expiry", ttl_s=601)

    def test_expiry_later_after_time_passed(self):
        parent = self.root()
        self.clock.advance(400)
        self.assert_refused("expiry", _parent=parent, ttl_s=300)

    def test_audience_changed(self):
        self.assert_refused("audience", audience="other-service")

    def test_task_changed(self):
        self.assert_refused("task_id", task_id="task-2")

    def test_approval_dropped(self):
        parent = self.root(requires_approval=True)
        self.assert_refused("requires_approval", _parent=parent)

    def test_minted_by_non_delegate(self):
        self.assert_refused("delegate_chain", _as="rogue")

    def test_minted_by_the_delegator_not_the_delegate(self):
        self.assert_refused("delegate_chain", _as="requester-1")

    def test_child_of_revoked_parent(self):
        parent = self.root()
        self.assertEqual(self.as_("requester-1", "POST", "/grants/%s/revoke" % parent["grant_id"])[0], 200)
        self.assert_refused("parent_state", _parent=parent)

    def test_child_of_expired_parent(self):
        parent = self.root()
        self.clock.advance(601)
        self.assert_refused("parent_state", _parent=parent)

    def test_grandchild_cannot_widen_back(self):
        parent = self.root()
        status, out = self.child(parent["grant_id"], delegate="coordinator-py", _as="coordinator-py")
        self.assertEqual(status, 201, out)
        self.assert_refused("constraints", _parent=out["grant"],
                            permitted_actions=[create_with(vendor_in=["V-100"], max_amount_minor=50000)])


class NarrowingAccepted(AuthzCase, unittest.TestCase):
    def test_narrower_child(self):
        parent = self.root()
        status, out = self.child(parent["grant_id"])
        self.assertEqual(status, 201, out)
        g = out["grant"]
        self.assertEqual(g["parent_grant_id"], parent["grant_id"])
        self.assertEqual(g["delegator"]["principal_id"], "coordinator-py")
        self.assertEqual(g["delegate"], {"principal_id": "worker-ts", "kind": "agent", "issuer": "authz-sim"})
        self.assertLessEqual(g["expires_at"], parent["expires_at"])

    def test_equal_child(self):
        parent = self.root()
        status, out = self.child(parent["grant_id"], permitted_actions=[CREATE, SUBMIT, READ], max_calls=5, ttl_s=600)
        self.assertEqual(status, 201, out)

    def test_child_may_add_a_known_restriction(self):
        parent = self.root(permitted_actions=[{"action": "po.create", "resource_type": "purchase_order"}])
        status, out = self.child(parent["grant_id"], permitted_actions=[create_with(currency_in=["USD"], max_amount_minor=5)])
        self.assertEqual(status, 201, out)

    def test_unknown_constraint_carried_unchanged(self):
        parent = self.root(permitted_actions=[create_with(vendor_in=["V-100"], region="EU")])
        status, out = self.child(parent["grant_id"], permitted_actions=[create_with(vendor_in=["V-100"], region="EU")])
        self.assertEqual(status, 201, out)


class RootGrantRules(AuthzCase, unittest.TestCase):
    def test_agent_cannot_mint_root(self):
        status, out = self.as_("rogue", "POST", "/grants", {
            "task_id": "task-9", "delegate": "rogue", "audience": "erp-mcp", "permitted_actions": [SUBMIT], "ttl_s": 60})
        self.assertEqual((status, out["error"]), (403, "not_requester"))
        self.assertEqual(self.events("grant_refused")[0]["error"], "not_requester")

    def test_other_requester_cannot_add_root_to_a_task(self):
        self.root()
        status, out = self.as_("requester-2", "POST", "/grants", {
            "task_id": "task-1", "delegate": "rogue", "audience": "erp-mcp", "permitted_actions": [SUBMIT], "ttl_s": 60})
        self.assertEqual((status, out["error"]), (403, "not_requester"))

    def test_malformed_bodies(self):
        base = {"task_id": "t", "delegate": "worker-ts", "audience": "erp-mcp", "permitted_actions": [SUBMIT], "ttl_s": 60}
        bad = [
            dict(base, ttl_s=0), dict(base, ttl_s=1.5), dict(base, ttl_s=True), dict(base, max_calls=0),
            dict(base, max_calls=2.0), dict(base, delegate="nobody"), dict(base, permitted_actions=[]),
            dict(base, permitted_actions=[SUBMIT, SUBMIT]), dict(base, extra=1), dict(base, requires_approval="yes"),
            dict(base, permitted_actions=[{"action": "po.create", "resource_type": "purchase_order",
                                           "constraints": {"max_amount_minor": 10.5}}]),
            dict(base, permitted_actions=[{"action": "po.create", "resource_type": "purchase_order",
                                           "constraints": {"vendor_in": "V-100"}}]),
            dict(base, delegate={"principal_id": "worker-ts", "kind": "human"}),
            {k: v for k, v in base.items() if k != "ttl_s"}, [], "x",
        ]
        for body in bad:
            status, out = self.as_("requester-1", "POST", "/grants", body)
            self.assertEqual((status, out.get("error")), (400, "invalid_request"), body)
        self.assertEqual(self.as_("verifier", "GET", "/audit/grants")[1]["records"], [])

    def test_unauthenticated(self):
        from services.authz.tests.helpers import call
        self.assertEqual(call(self.server.url, "POST", "/grants", None, None, {})[0], 401)
        self.assertEqual(call(self.server.url, "POST", "/grants", "requester-1", "wrong-secret-wrong-secret", {})[0], 401)
        self.assertEqual(call(self.server.url, "POST", "/grants", "nobody", self.principals["rogue"]["secret"], {})[0], 401)


if __name__ == "__main__":
    unittest.main()
