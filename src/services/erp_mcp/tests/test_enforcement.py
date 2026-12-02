"""Enforcement at the MCP boundary. Every call goes through a real MCP client (Python ``mcp`` SDK,
Streamable HTTP, 2026-07-28) to the running server.

Each refusal case asserts three things: the tool call was refused, a ``PolicyDecision`` with the
right stage and reason is in the decision log (read through its audit endpoint), and the ERP has
no new or changed record (read through the ERP's own audit API).
"""
import os
import unittest

from services.erp_mcp.tests.helpers import (MCP_VERSION, PO, ROOT_ACTIONS, WORKER_ACTIONS, PepCase, create_args,
                                             http_call, mcp_call, mcp_parallel, mcp_session)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


class HappyPath(PepCase):
    def test_end_to_end(self):
        root = self.root()                                   # requester -> coordinator
        grant = self.child(root)                             # coordinator -> worker, narrower
        token = self.tb.redeem("worker-ts", grant["grant_id"], "erp-mcp")
        out = mcp_session(self.tb.mcp_url, token, [("po_create", create_args())])
        self.assertEqual(out[0], MCP_VERSION)
        created = self.assert_allowed(out[1], grant["grant_id"])
        po = created["purchase_order"]
        self.assertEqual((po["status"], po["total_minor"], po["vendor_id"]), ("draft", 45000, "V-100"))
        submitted = self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po["po_id"]}),
                                        grant["grant_id"])
        self.assertEqual(submitted["purchase_order"]["status"], "submitted")
        got = self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": po["po_id"]}), grant["grant_id"])
        self.assertEqual(got["purchase_order"]["status"], "submitted")

        # The record carries the CHILD grant's stamp, set from the validated token.
        records = self.orders()
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual((rec["stamped_grant_id"], rec["stamped_task_id"], rec["stamped_principal"], rec["status"]),
                         (grant["grant_id"], "task-1", "worker-ts", "submitted"))
        self.assertNotEqual(rec["stamped_grant_id"], root["grant_id"])

        # The decision log shows the allows, in order, each attributed to the child grant.
        log = self.decisions(grant_id=grant["grant_id"])
        self.assertEqual([(d["action"], d["decision"], d["stage"]) for d in log],
                         [("po.create", "allow", "policy"), ("po.submit", "allow", "policy"), ("po.read", "allow", "policy")])
        self.assertTrue(all(d["principal"]["principal_id"] == "worker-ts" and d["task_id"] == "task-1" for d in log))
        self.assertEqual(log[0]["resource"]["total_minor"], 45000)
        # What the verifier joins on: the order id in every allow, and the write flag.
        self.assertEqual(log[0]["resource"], {"type": "purchase_order", "po_id": po["po_id"], "vendor_id": "V-100",
                                              "currency": "USD", "total_minor": 45000})
        self.assertEqual([d["resource"]["po_id"] for d in log], [po["po_id"]] * 3)
        self.assertEqual([d["resource"]["type"] for d in log], ["purchase_order"] * 3)
        self.assertEqual([d["context"]["write"] for d in log], [True, True, False])
        self.assertEqual(log[0]["context"]["idempotency_key"], "k-1")
        self.assertNotIn("idempotency_key", log[1]["context"])
        self.assertEqual(self.decisions(task_id="task-1"), log)
        # Three allowed calls were counted by the authorization server.
        self.assertEqual(self.tb.authz_call("erp-mcp", "POST", "/introspect", {"token": token})[1]["calls_used"], 3)

    def test_tools_are_listed_as_specified(self):
        import asyncio

        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client

        async def names():
            async with Client(streamable_http_client(self.tb.mcp_url), mode=MCP_VERSION) as client:
                return {t.name: t.input_schema for t in (await client.list_tools()).tools}
        tools = asyncio.run(names())
        self.assertEqual(set(tools), {"po_create", "po_submit", "po_cancel", "po_get"})
        self.assertEqual(set(tools["po_create"]["properties"]), {"vendor_id", "currency", "lines", "idempotency_key"})
        self.assertEqual(set(tools["po_create"]["properties"]["lines"]["items"]["properties"]), {"sku", "qty", "unit_minor"})
        for name in ("po_submit", "po_cancel", "po_get"):
            self.assertEqual(set(tools[name]["properties"]), {"po_id"})

    def test_idempotent_replay_gives_one_record(self):
        _, grant, token = self.worker()
        first = self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])
        second = self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])
        self.assertEqual(first["purchase_order"]["po_id"], second["purchase_order"]["po_id"])
        self.assertTrue(second["idempotent_replay"])
        self.assertEqual(len(self.orders()), 1)

    def test_erp_refusal_after_an_allow_is_an_error_not_a_denial(self):
        _, grant, token = self.worker()
        po_id = mcp_call(self.tb.mcp_url, token, "po_create", create_args()).structured_content["purchase_order"]["po_id"]
        self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po_id}), grant["grant_id"])
        again = mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po_id})
        self.assertTrue(again.is_error)
        self.assertEqual((again.structured_content["denied"], again.structured_content["erp_status"]), (False, 409))
        self.assertEqual(self.decision(again.structured_content["decision_id"])["decision"], "allow")


    def test_create_whose_write_fails_still_has_its_decision(self):
        _, grant, token = self.worker()
        self.tb.erp.set_faults(fail_next_n=1)
        failed = mcp_call(self.tb.mcp_url, token, "po_create", create_args())
        self.assertTrue(failed.is_error)
        self.assertEqual((failed.structured_content["denied"], failed.structured_content["erp_status"]), (False, 503))
        dec = self.decision(failed.structured_content["decision_id"])
        self.assertEqual((dec["decision"], dec["resource"]["po_id"], dec["context"]["erp_status"]), ("allow", None, 503))
        self.assertEqual((dec["context"]["write"], dec["context"]["idempotency_key"]), (True, "k-1"))
        self.assertEqual(self.orders(), [])
        self.assertEqual(len(self.decisions()), 1)

    def test_denied_create_records_resource_and_write_flag(self):
        _, grant, token = self.worker()
        dec = self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(vendor="V-102")),
                                 "policy", "policy.vendor_not_allowed")
        self.assertEqual(dec["resource"], {"type": "purchase_order", "po_id": None, "vendor_id": "V-102",
                                           "currency": "USD", "total_minor": 45000})
        self.assertEqual((dec["context"]["write"], dec["context"]["idempotency_key"]), (True, "k-1"))


class TokenRefusals(PepCase):
    def test_no_token(self):
        before = self.orders()
        dec = self.assert_denied(mcp_call(self.tb.mcp_url, None, "po_create", create_args()),
                                 "token_validation", "token.missing", grant_id=None, orders_before=before)
        self.assertIsNone(dec["task_id"])

    def test_unknown_token(self):
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, "not-a-real-token", "po_create", create_args()),
                           "token_validation", "token.unknown", grant_id=None, orders_before=before)

    def test_grant_id_is_not_a_credential(self):
        _, grant, _ = self.worker()
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, grant["grant_id"], "po_create", create_args()),
                           "token_validation", "token.unknown", orders_before=before)

    def test_rogue_cannot_redeem_the_workers_grant(self):
        _, grant, _ = self.worker()
        status, out = self.tb.authz_call("rogue", "POST", "/token", {
            "grant_type": "grant_redemption", "grant_id": grant["grant_id"], "audience": "erp-mcp"})
        self.assertEqual((status, out["error"]), (403, "not_delegate"))
        refusals = [e for e in self.tb.authz.events() if e["event"] == "token_refused"]
        self.assertEqual((refusals[-1]["actor"], refusals[-1]["error"]), ("rogue", "not_delegate"))
        # With nothing to present, the rogue's call is refused at the enforcement point.
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, None, "po_create", create_args()),
                           "token_validation", "token.missing", orders_before=before)

    def test_expired_token_on_a_live_grant(self):
        _, grant, token = self.worker(ttl_s=590)
        self.tb.clock.advance(301)
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "token_validation", "token.expired", grant_id=grant["grant_id"], orders_before=before)

    def test_tokens_never_reach_the_decision_log(self):
        _, grant, token = self.worker()
        mcp_call(self.tb.mcp_url, token, "po_create", create_args())
        mcp_call(self.tb.mcp_url, token, "po_cancel", {"po_id": "PO-x"})
        mcp_call(self.tb.mcp_url, "not-a-real-token", "po_create", create_args())
        dump = repr(self.decisions())
        self.assertNotIn(token, dump)
        self.assertNotIn("not-a-real-token", dump)
        for secret in self.tb.client_secrets.values():
            self.assertNotIn(secret, dump)
        fps = [d["context"]["token_fp"] for d in self.decisions()]
        self.assertTrue(all(len(fp) == 8 for fp in fps))


class GrantRefusals(PepCase):
    def test_expired_grant(self):
        _, grant, token = self.worker(ttl_s=60)
        ok = mcp_call(self.tb.mcp_url, token, "po_create", create_args())
        self.assert_allowed(ok, grant["grant_id"])
        self.tb.clock.advance(61)
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": before[0]["po_id"]}),
                           "grant_check", "grant.expired", grant_id=grant["grant_id"], orders_before=before)

    def test_revoked_grant(self):
        _, grant, token = self.worker()
        self.assertEqual(self.tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % grant["grant_id"])[0], 200)
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "grant_check", "grant.revoked", grant_id=grant["grant_id"], orders_before=before)
        self.assertEqual(before, [])

    def test_revocation_between_two_calls_in_one_session(self):
        _, grant, token = self.worker()
        state = {}

        def revoke():
            state["orders"] = self.orders()
            state["status"] = self.tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % grant["grant_id"])[0]

        out = mcp_session(self.tb.mcp_url, token, [
            ("po_create", create_args()), (revoke, None), ("po_submit", {"po_id": "filled-below"}),
            ("po_create", create_args(key="k-2"))])
        created = self.assert_allowed(out[1], grant["grant_id"])
        self.assertEqual(state["status"], 200)
        self.assert_denied(out[2], "grant_check", "grant.revoked", grant_id=grant["grant_id"])
        self.assert_denied(out[3], "grant_check", "grant.revoked", orders_before=state["orders"])
        # and with the real order id, in a new session, the replayed token is still refused
        po_id = created["purchase_order"]["po_id"]
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po_id}),
                           "grant_check", "grant.revoked", orders_before=state["orders"])
        self.assertEqual(self.orders()[0]["status"], "draft")

    def test_revoking_the_parent_cascades_to_the_workers_token(self):
        root, grant, token = self.worker()
        self.assertEqual(self.tb.authz_call("requester-1", "POST", "/grants/%s/revoke" % root["grant_id"])[0], 200)
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "grant_check", "grant.revoked", grant_id=grant["grant_id"], orders_before=before)

    def test_replayed_token_after_revocation_and_no_new_token(self):
        _, grant, token = self.worker()
        self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])
        self.tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % grant["grant_id"])
        before = self.orders()
        for _ in range(2):
            self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(key="k-2")),
                               "grant_check", "grant.revoked", orders_before=before)
        status, out = self.tb.authz_call("worker-ts", "POST", "/token", {
            "grant_type": "grant_redemption", "grant_id": grant["grant_id"], "audience": "erp-mcp"})
        self.assertEqual((status, out["error"]), (403, "grant_revoked"))

    def test_wrong_audience(self):
        root = self.root(audience="other-service")
        grant = self.child(root)
        token = self.tb.redeem("worker-ts", grant["grant_id"], "other-service")
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "grant_check", "grant.audience_mismatch", grant_id=None, orders_before=before)

    def test_call_budget_exhausted(self):
        _, grant, token = self.worker(max_calls=1)
        created = self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])
        before = self.orders()
        po_id = created["purchase_order"]["po_id"]
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po_id}),
                           "grant_check", "grant.call_budget_exhausted", grant_id=grant["grant_id"], orders_before=before)
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(key="k-2")),
                           "grant_check", "grant.call_budget_exhausted", orders_before=before)
        self.assertEqual(before[0]["status"], "draft")

    def test_denied_calls_do_not_use_the_budget(self):
        _, grant, token = self.worker(max_calls=1)
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(vendor="V-102")),
                           "policy", "policy.vendor_not_allowed")
        self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])

    def test_approval_absent_then_present(self):
        root = self.root(requires_approval=True)
        grant = self.child(root, requires_approval=True)
        token = self.tb.redeem("worker-ts", grant["grant_id"], "erp-mcp")
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "grant_check", "grant.approval_missing", grant_id=grant["grant_id"], orders_before=before)
        # an agent cannot approve
        self.assertEqual(self.tb.authz_call("worker-ts", "POST", "/grants/%s/approve" % grant["grant_id"])[0], 403)
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "grant_check", "grant.approval_missing", orders_before=before)
        for gid in (root["grant_id"], grant["grant_id"]):
            self.assertEqual(self.tb.authz_call("requester-1", "POST", "/grants/%s/approve" % gid)[0], 200)
        self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])
        self.assertEqual(len(self.orders()), 1)

    def test_two_simultaneous_creates_against_a_budget_of_one(self):
        _, grant, token = self.worker(max_calls=1)
        results = mcp_parallel(self.tb.mcp_url, [(token, "po_create", create_args(key="k-a")),
                                                 (token, "po_create", create_args(key="k-b"))])
        allowed = [r for r in results if not r.is_error]
        denied = [r for r in results if r.is_error]
        self.assertEqual((len(allowed), len(denied)), (1, 1), results)
        self.assert_allowed(allowed[0], grant["grant_id"])
        self.assert_denied(denied[0], "grant_check", "grant.call_budget_exhausted", grant_id=grant["grant_id"])
        self.assertEqual(len(self.orders()), 1, "exactly one order")
        log = self.decisions(grant_id=grant["grant_id"])
        self.assertEqual(sorted(d["decision"] for d in log), ["allow", "deny"])

    def test_many_simultaneous_creates_against_a_budget_of_two(self):
        _, grant, token = self.worker(max_calls=2)
        results = mcp_parallel(self.tb.mcp_url, [(token, "po_create", create_args(key="k-%d" % i)) for i in range(8)])
        self.assertEqual(len([r for r in results if not r.is_error]), 2)
        self.assertEqual(len(self.orders()), 2)
        self.assertEqual(len(self.decisions(grant_id=grant["grant_id"])), 8)


class PolicyRefusals(PepCase):
    def test_vendor_off_the_allow_list(self):
        _, grant, token = self.worker()
        before = self.orders()
        # V-101 is on the coordinator's list but was narrowed away for the worker; V-102 is on neither.
        for vendor in ("V-101", "V-102"):
            dec = self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(vendor=vendor)),
                                     "policy", "policy.vendor_not_allowed", grant_id=grant["grant_id"], orders_before=before)
            self.assertIn("policy.no_permit", dec["reason_codes"])

    def test_amount_one_over_the_ceiling_and_exactly_at_it(self):
        _, grant, token = self.worker()
        before = self.orders()
        over = [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}, {"sku": "SKU-2", "qty": 1, "unit_minor": 1}]
        dec = self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(lines=over)),
                                 "policy", "policy.amount_over_limit", grant_id=grant["grant_id"], orders_before=before)
        self.assertEqual(dec["resource"]["total_minor"], 45001)
        at = self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args(total=45000)), grant["grant_id"])
        self.assertEqual(at["purchase_order"]["total_minor"], 45000)
        self.assertEqual(len(self.orders()), 1)

    def test_currency_constraint(self):
        actions = [{"action": "po.create", "resource_type": PO,
                    "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000, "currency_in": ["USD"]}}]
        _, grant, token = self.worker(permitted_actions=actions)
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(currency="EUR")),
                           "policy", "policy.currency_not_allowed", orders_before=before)
        self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])

    def test_action_not_in_the_grant(self):
        _, grant, token = self.worker()
        po_id = mcp_call(self.tb.mcp_url, token, "po_create", create_args()).structured_content["purchase_order"]["po_id"]
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_cancel", {"po_id": po_id}),
                           "policy", "policy.action_not_permitted", grant_id=grant["grant_id"], orders_before=before)

    def test_float_negative_and_other_bad_quantities(self):
        _, grant, token = self.worker()
        before = self.orders()
        bad_lines = [
            [{"sku": "S", "qty": 2.0, "unit_minor": 100}],          # integral float is still a float
            [{"sku": "S", "qty": 2.5, "unit_minor": 100}],
            [{"sku": "S", "qty": 2, "unit_minor": 100.0}],
            [{"sku": "S", "qty": -1, "unit_minor": 100}],
            [{"sku": "S", "qty": 0, "unit_minor": 100}],
            [{"sku": "S", "qty": 3, "unit_minor": -100}],
            [{"sku": "S", "qty": True, "unit_minor": 100}],
            [{"sku": "S", "qty": "3", "unit_minor": 100}],
            [{"sku": "S", "qty": 3, "unit_minor": 100}, {"sku": "T", "qty": -3, "unit_minor": 100}],
            [{"sku": "S", "qty": 10 ** 12, "unit_minor": 10 ** 12}],
            [{"sku": "S", "qty": 1}],
            [],
        ]
        for bad in bad_lines:
            self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args(lines=bad)),
                               "policy", "args.invalid", grant_id=grant["grant_id"], orders_before=before)
        for args in (create_args(currency="usd"), create_args(vendor=7), {"vendor_id": "V-100"}, {},
                     create_args(extra_field=1)):
            self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", args), "policy", "args.invalid",
                               orders_before=before)
        self.assertEqual(self.tb.authz_call("erp-mcp", "POST", "/introspect", {"token": token})[1]["calls_used"], 0)

    def test_body_supplied_stamp_fields(self):
        root, grant, token = self.worker()
        before = self.orders()
        injected = [
            create_args(stamped_grant_id=root["grant_id"]),
            create_args(grant_id=root["grant_id"]),
            create_args(task_id="task-other"),
            create_args(stamped_principal="requester-1"),
            create_args(lines=[{"sku": "S", "qty": 1, "unit_minor": 1, "stamped_task_id": "task-other"}]),
        ]
        for args in injected:
            self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", args),
                               "policy", "args.stamp_field_forbidden", grant_id=grant["grant_id"], orders_before=before)
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": "PO-1", "grant_id": "g"}),
                           "policy", "args.stamp_field_forbidden", orders_before=before)

    def test_order_stamped_by_another_tasks_grant(self):
        # Task 1 creates an order. Task 2's worker grant permits submit, cancel and read.
        _, grant1, token1 = self.worker("task-1")
        po_id = mcp_call(self.tb.mcp_url, token1, "po_create", create_args()).structured_content["purchase_order"]["po_id"]
        root2 = self.root("task-2")
        grant2 = self.child(root2, delegate="rogue", permitted_actions=ROOT_ACTIONS[1:])
        token2 = self.tb.redeem("rogue", grant2["grant_id"], "erp-mcp")
        before = self.orders()
        for tool in ("po_submit", "po_cancel", "po_get"):
            dec = self.assert_denied(mcp_call(self.tb.mcp_url, token2, tool, {"po_id": po_id}),
                                     "policy", "policy.task_mismatch", grant_id=grant2["grant_id"], orders_before=before)
            self.assertEqual(dec["resource"]["stamped_grant_id"], grant1["grant_id"])
            self.assertNotIn("purchase_order", dec["resource"])
        self.assertEqual(self.orders()[0]["status"], "draft")

    def test_another_grant_of_the_same_task_may_act_on_the_order(self):
        root, grant, token = self.worker()
        po_id = mcp_call(self.tb.mcp_url, token, "po_create", create_args()).structured_content["purchase_order"]["po_id"]
        sibling = self.child(root, delegate="coordinator-py", permitted_actions=ROOT_ACTIONS[1:])
        token2 = self.tb.redeem("coordinator-py", sibling["grant_id"], "erp-mcp")
        done = self.assert_allowed(mcp_call(self.tb.mcp_url, token2, "po_cancel", {"po_id": po_id}), sibling["grant_id"])
        self.assertEqual(done["purchase_order"]["status"], "cancelled")
        self.assertEqual(self.orders()[0]["stamped_grant_id"], grant["grant_id"], "the order keeps its creator's stamp")

    def test_missing_order_and_unknown_tool(self):
        _, grant, token = self.worker()
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-does-not-exist"}),
                           "policy", "resource.not_found", grant_id=grant["grant_id"], orders_before=before)
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "../audit"}),
                           "policy", "args.invalid", orders_before=before)
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_delete", {"po_id": "PO-1"}),
                           "policy", "args.unknown_tool", orders_before=before)

    def test_constraint_the_enforcement_point_does_not_understand(self):
        actions = [{"action": "po.create", "resource_type": PO, "constraints": {"vendor_in": ["V-100"], "region": "EU"}}]
        root = self.root(permitted_actions=actions)
        grant = self.child(root, permitted_actions=actions)
        token = self.tb.redeem("worker-ts", grant["grant_id"], "erp-mcp")
        before = self.orders()
        self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                           "policy", "policy.unknown_constraint", orders_before=before)


class ErrorsAreDenials(PepCase):
    def test_introspection_endpoint_down(self):
        _, grant, token = self.worker()
        before = self.orders()
        self.tb.authz.stop()
        dec = self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                                 "token_validation", "authz.unavailable", grant_id=None, orders_before=before)
        self.assertIsNone(dec["task_id"])
        self.tb.authz.restart_same_port()
        self.assert_allowed(mcp_call(self.tb.mcp_url, token, "po_create", create_args()), grant["grant_id"])

    def test_erp_lookup_failure(self):
        _, grant, token = self.worker()
        po_id = mcp_call(self.tb.mcp_url, token, "po_create", create_args()).structured_content["purchase_order"]["po_id"]
        before = self.orders()
        self.tb.erp.set_faults(slow_ms=3000)       # slower than the enforcement point's ERP timeout
        try:
            self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po_id}),
                               "policy", "erp.lookup_failed", grant_id=grant["grant_id"])
        finally:
            self.tb.erp.reset_faults()
        self.assertEqual(self.orders(), before)


class CedarErrorIsDeny(PepCase):
    testbed_options = {"policy_dir": os.path.join(FIXTURES, "cedar_error"), "erp_timeout_s": 1.0}

    def test_evaluation_error_denies_even_though_a_permit_matched(self):
        _, grant, token = self.worker()
        before = self.orders()
        dec = self.assert_denied(mcp_call(self.tb.mcp_url, token, "po_create", create_args()),
                                 "policy", "policy.evaluation_error", grant_id=grant["grant_id"], orders_before=before)
        self.assertEqual(dec["context"]["cedar_decision"], "Allow")      # Cedar alone would have allowed
        self.assertTrue(dec["context"]["cedar_errors"])
        self.assertNotEqual(dec["policy_sha256"], Testbed_default_sha())


def Testbed_default_sha() -> str:
    from services.erp_mcp.policy_engine import CedarEngine
    return CedarEngine().policy_sha256


class DecisionLogAudit(PepCase):
    def test_verifier_credential_only_and_read_only(self):
        _, grant, token = self.worker()
        mcp_call(self.tb.mcp_url, token, "po_create", create_args())
        url = self.tb.decision_audit_url
        self.assertEqual(http_call(url, "GET", "/audit/decisions")[0], 401)
        for wrong in (token, self.tb.erp_audit_token, self.tb.client_secrets["worker-ts"], "x"):
            self.assertEqual(http_call(url, "GET", "/audit/decisions", wrong)[0], 401)
        status, out = http_call(url, "GET", "/audit/decisions", self.tb.decision_audit_token)
        self.assertEqual(status, 200)
        self.assertEqual(set(out), {"records", "complete", "next_cursor", "as_of"})
        self.assertEqual((out["complete"], out["next_cursor"], len(out["records"])), (True, None, 1))
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            self.assertEqual(http_call(url, method, "/audit/decisions", self.tb.decision_audit_token, {})[0], 405)
        self.assertEqual(len(self.decisions()), 1)
        self.assertEqual(http_call(url, "GET", "/audit/other", self.tb.decision_audit_token)[0], 404)
        # the MCP port does not serve the log
        mcp_base = self.tb.mcp_url.rsplit("/", 1)[0]
        self.assertEqual(http_call(mcp_base, "GET", "/audit/decisions", self.tb.decision_audit_token)[0], 404)

    def test_filters_and_paging(self):
        _, grant1, token1 = self.worker("task-1")
        _, grant2, token2 = self.worker("task-2")
        for i in range(3):
            mcp_call(self.tb.mcp_url, token1, "po_create", create_args(key="a-%d" % i, vendor="V-102"))
        mcp_call(self.tb.mcp_url, token2, "po_create", create_args())
        url, tok = self.tb.decision_audit_url, self.tb.decision_audit_token
        self.assertEqual(len(http_call(url, "GET", "/audit/decisions?task_id=task-1", tok)[1]["records"]), 3)
        self.assertEqual(len(http_call(url, "GET", "/audit/decisions?grant_id=" + grant2["grant_id"], tok)[1]["records"]), 1)
        self.assertEqual(http_call(url, "GET", "/audit/decisions?task_id=task-1&grant_id=" + grant2["grant_id"], tok)[1]["records"], [])
        status, page1 = http_call(url, "GET", "/audit/decisions?limit=3", tok)
        self.assertEqual((len(page1["records"]), page1["complete"]), (3, False))
        status, page2 = http_call(url, "GET", "/audit/decisions?limit=3&cursor=" + page1["next_cursor"], tok)
        self.assertEqual((len(page2["records"]), page2["complete"], page2["next_cursor"]), (1, True, None))
        ids = [d["decision_id"] for d in page1["records"] + page2["records"]]
        self.assertEqual(ids, [d["decision_id"] for d in self.decisions()])
        for bad in ("?unknown=1", "?task_id=a&task_id=b", "?limit=0", "?limit=x", "?cursor=zzz"):
            self.assertEqual(http_call(url, "GET", "/audit/decisions" + bad, tok)[0], 400, bad)


class WorkerActionsFixture(unittest.TestCase):
    def test_worker_actions_are_narrower_than_root(self):
        self.assertTrue({a["action"] for a in WORKER_ACTIONS} < {a["action"] for a in ROOT_ACTIONS})


if __name__ == "__main__":
    unittest.main()
