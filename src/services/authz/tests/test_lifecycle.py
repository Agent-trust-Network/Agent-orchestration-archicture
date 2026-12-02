"""Redemption, single use, expiry, revocation and its cascade, approval, call counting, introspection, audit."""
import unittest

from services.authz.tests.helpers import SUBMIT, AuthzCase, call


class Lifecycle(AuthzCase, unittest.TestCase):
    def worker_grant(self, **over):
        parent = self.root(**{k: v for k, v in over.items() if k in ("requires_approval",)})
        status, out = self.child(parent["grant_id"], **{k: v for k, v in over.items() if k != "requires_approval"},
                                 **({"requires_approval": True} if over.get("requires_approval") else {}))
        self.assertEqual(status, 201, out)
        return parent, out["grant"]

    def redeem(self, grant, who="worker-ts", audience="erp-mcp"):
        return self.as_(who, "POST", "/token", {"grant_type": "grant_redemption", "grant_id": grant["grant_id"],
                                                 "audience": audience})

    def introspect(self, token, who="erp-mcp"):
        status, out = self.as_(who, "POST", "/introspect", {"token": token})
        self.assertEqual(status, 200)
        return out

    # ----- redemption -----

    def test_redeem_and_introspect(self):
        _, grant = self.worker_grant()
        status, out = self.redeem(grant)
        self.assertEqual(status, 200, out)
        self.assertEqual(out["grant_id"], grant["grant_id"])
        self.assertLessEqual(out["expires_in"], 300)
        info = self.introspect(out["access_token"])
        self.assertTrue(info["active"])
        self.assertEqual(info["principal"]["principal_id"], "worker-ts")
        self.assertEqual(info["grant"], grant)
        self.assertEqual((info["task_id"], info["calls_used"], info["approved"]), ("task-1", 0, True))

    def test_redeem_by_non_delegate_refused(self):
        _, grant = self.worker_grant()
        for who in ("rogue", "coordinator-py", "requester-1"):
            status, out = self.redeem(grant, who=who)
            self.assertEqual((status, out["error"]), (403, "not_delegate"))
            self.assertNotIn("access_token", out)
        refusals = self.events("token_refused")
        self.assertEqual([(e["actor"], e["error"]) for e in refusals],
                         [("rogue", "not_delegate"), ("coordinator-py", "not_delegate"), ("requester-1", "not_delegate")])
        self.assertEqual(self.events("token_issued"), [])

    def test_redeem_for_other_audience_refused(self):
        _, grant = self.worker_grant()
        status, out = self.redeem(grant, audience="other-service")
        self.assertEqual((status, out["error"]), (403, "wrong_audience"))

    def test_second_redemption_while_token_live_refused(self):
        _, grant = self.worker_grant()
        self.assertEqual(self.redeem(grant)[0], 200)
        status, out = self.redeem(grant)
        self.assertEqual((status, out["error"]), (409, "token_already_live"))
        self.assertEqual(len(self.events("token_issued")), 1)

    def test_re_redemption_after_token_expiry_is_logged(self):
        _, grant = self.worker_grant(ttl_s=550)
        first = self.redeem(grant)[1]["access_token"]
        self.clock.advance(301)
        self.assertEqual(self.introspect(first)["reason"], "token_expired")
        status, out = self.redeem(grant)
        self.assertEqual(status, 200, out)
        self.assertLessEqual(out["expires_in"], 550 - 301)
        self.assertEqual([e["redemption"] for e in self.events("token_issued")], [1, 2])
        self.assertFalse(self.introspect(first)["active"])   # the old token stays dead

    def test_token_never_outlives_grant(self):
        _, grant = self.worker_grant(ttl_s=30)
        out = self.redeem(grant)[1]
        self.assertLessEqual(out["expires_in"], 30)
        self.clock.advance(31)
        self.assertEqual(self.introspect(out["access_token"])["reason"], "grant_expired")

    def test_redeem_expired_grant_refused(self):
        _, grant = self.worker_grant(ttl_s=30)
        self.clock.advance(30)
        status, out = self.redeem(grant)
        self.assertEqual((status, out["error"]), (403, "grant_expired"))

    def test_tokens_are_never_logged(self):
        _, grant = self.worker_grant()
        token = self.redeem(grant)[1]["access_token"]
        self.introspect(token)
        self.introspect(token, who="rogue")
        dump = repr(self.server.events()) + repr(self.as_("verifier", "GET", "/audit/events")[1])
        self.assertNotIn(token, dump)
        fps = {e["token_fp"] for e in self.server.events() if "token_fp" in e}
        self.assertTrue(fps and all(len(fp) == 8 and int(fp, 16) >= 0 for fp in fps))
        for entry in self.principals.values():
            self.assertNotIn(entry["secret"], dump)

    # ----- introspection -----

    def test_introspect_by_non_audience_reveals_nothing(self):
        _, grant = self.worker_grant()
        token = self.redeem(grant)[1]["access_token"]
        for who in ("rogue", "worker-ts", "verifier"):
            self.assertEqual(self.introspect(token, who=who), {"active": False, "reason": "wrong_audience"})

    def test_introspect_unknown_token(self):
        self.assertEqual(self.introspect("made-up"), {"active": False, "reason": "unknown_token"})

    # ----- revocation -----

    def test_revoke_by_delegator_kills_token_and_redemption(self):
        _, grant = self.worker_grant()
        token = self.redeem(grant)[1]["access_token"]
        status, out = self.as_("coordinator-py", "POST", "/grants/%s/revoke" % grant["grant_id"])
        self.assertEqual(status, 200, out)
        info = self.introspect(token)
        self.assertEqual((info["active"], info["reason"], info["grant_id"]), (False, "revoked", grant["grant_id"]))
        status, out = self.redeem(grant)
        self.assertEqual((status, out["error"]), (403, "grant_revoked"))

    def test_revoke_cascades_to_children_and_their_tokens(self):
        parent, grant = self.worker_grant()
        token = self.redeem(grant)[1]["access_token"]
        status, out = self.as_("requester-1", "POST", "/grants/%s/revoke" % parent["grant_id"])
        self.assertEqual(status, 200)
        self.assertEqual(out["revoked"], sorted([parent["grant_id"], grant["grant_id"]]))
        self.assertEqual(self.introspect(token)["reason"], "revoked")
        records = self.as_("verifier", "GET", "/audit/grants?task_id=task-1")[1]["records"]
        self.assertTrue(all(r["revoked_at"] is not None for r in records) and len(records) == 2)
        cascade = [e for e in self.events("grant_revoked") if e["grant_id"] == grant["grant_id"]]
        self.assertEqual(cascade[0]["cascade_from"], parent["grant_id"])

    def test_task_requester_may_revoke_a_child(self):
        _, grant = self.worker_grant()
        self.assertEqual(self.as_("requester-1", "POST", "/grants/%s/revoke" % grant["grant_id"])[0], 200)

    def test_revoke_by_others_refused(self):
        parent, grant = self.worker_grant()
        for who, gid in (("worker-ts", grant["grant_id"]), ("rogue", grant["grant_id"]),
                         ("requester-2", parent["grant_id"]), ("coordinator-py", parent["grant_id"])):
            status, out = self.as_(who, "POST", "/grants/%s/revoke" % gid)
            self.assertEqual((status, out["error"]), (403, "not_authorized"), who)
        self.assertEqual(self.events("grant_revoked"), [])
        self.assertEqual(len(self.events("revoke_refused")), 4)

    # ----- approval -----

    def test_approval_only_by_a_human(self):
        _, grant = self.worker_grant(requires_approval=True)
        token = self.redeem(grant)[1]["access_token"]
        self.assertFalse(self.introspect(token)["approved"])
        for who in ("worker-ts", "coordinator-py", "erp-mcp"):
            status, out = self.as_(who, "POST", "/grants/%s/approve" % grant["grant_id"])
            self.assertEqual((status, out["error"]), (403, "not_human"))
        self.assertFalse(self.introspect(token)["approved"])
        self.assertEqual(self.as_("requester-1", "POST", "/grants/%s/approve" % grant["grant_id"])[0], 200)
        self.assertFalse(self.introspect(token)["approved"], "the parent also requires approval")
        self.assertEqual(self.as_("requester-1", "POST", "/grants/%s/approve" % grant["parent_grant_id"])[0], 200)
        self.assertTrue(self.introspect(token)["approved"])

    # ----- call counting -----

    def test_calls_counted_and_refused_past_budget(self):
        _, grant = self.worker_grant(max_calls=2)
        path = "/grants/%s/calls" % grant["grant_id"]
        self.assertEqual(self.as_("erp-mcp", "POST", path)[1]["calls_used"], 1)
        self.assertEqual(self.as_("erp-mcp", "POST", path)[1]["calls_used"], 2)
        status, out = self.as_("erp-mcp", "POST", path)
        self.assertEqual((status, out["error"]), (409, "call_budget_exhausted"))
        self.assertEqual(len(self.events("call_counted")), 2)

    def test_calls_only_from_the_audience(self):
        _, grant = self.worker_grant()
        for who in ("worker-ts", "rogue", "verifier"):
            status, out = self.as_(who, "POST", "/grants/%s/calls" % grant["grant_id"])
            self.assertEqual((status, out["error"]), (403, "not_audience"))

    def test_children_share_the_parent_budget(self):
        parent = self.root(max_calls=2)
        a = self.child(parent["grant_id"], max_calls=2)[1]["grant"]
        b = self.child(parent["grant_id"], max_calls=2, delegate="rogue")[1]["grant"]
        self.assertEqual(self.as_("erp-mcp", "POST", "/grants/%s/calls" % a["grant_id"])[0], 200)
        self.assertEqual(self.as_("erp-mcp", "POST", "/grants/%s/calls" % b["grant_id"])[0], 200)
        self.assertEqual(self.as_("erp-mcp", "POST", "/grants/%s/calls" % a["grant_id"])[1]["error"], "call_budget_exhausted")

    def test_no_calls_on_a_revoked_grant(self):
        _, grant = self.worker_grant()
        self.as_("coordinator-py", "POST", "/grants/%s/revoke" % grant["grant_id"])
        status, out = self.as_("erp-mcp", "POST", "/grants/%s/calls" % grant["grant_id"])
        self.assertEqual((status, out["error"]), (409, "grant_not_active"))

    # ----- audit and other doors -----

    def test_audit_is_for_the_verifier_only(self):
        self.worker_grant()
        for who in ("worker-ts", "rogue", "erp-mcp", "requester-1"):
            self.assertEqual(self.as_(who, "GET", "/audit/grants")[0], 403)
            self.assertEqual(self.as_(who, "GET", "/audit/events")[0], 403)
        status, out = self.as_("verifier", "GET", "/audit/grants?task_id=task-1")
        self.assertEqual((status, out["complete"], len(out["records"])), (200, True, 2))
        self.assertEqual(self.as_("verifier", "GET", "/audit/grants?task_id=nope")[1]["records"], [])
        self.assertEqual(self.as_("verifier", "GET", "/audit/grants?limit=1")[0], 400)

    def test_grant_task_lookup_for_the_audience_only(self):
        _, grant = self.worker_grant()
        self.assertEqual(self.as_("erp-mcp", "GET", "/grants/%s" % grant["grant_id"])[1],
                         {"grant_id": grant["grant_id"], "task_id": "task-1"})
        self.assertEqual(self.as_("rogue", "GET", "/grants/%s" % grant["grant_id"])[0], 403)
        self.assertEqual(self.as_("erp-mcp", "GET", "/grants/grant-missing")[0], 404)

    def test_other_methods_refused(self):
        self.assertEqual(self.as_("verifier", "DELETE", "/audit/grants")[0], 405)
        self.assertEqual(self.as_("requester-1", "PUT", "/grants", {})[0], 405)

    def test_stop_and_restart_keeps_state(self):
        _, grant = self.worker_grant()
        self.server.stop()
        with self.assertRaises(OSError):
            call(self.server.url, "GET", "/audit/grants", "verifier", self.principals["verifier"]["secret"])
        self.server.restart_same_port()
        self.assertEqual(len(self.as_("verifier", "GET", "/audit/grants")[1]["records"]), 2)


if __name__ == "__main__":
    unittest.main()
