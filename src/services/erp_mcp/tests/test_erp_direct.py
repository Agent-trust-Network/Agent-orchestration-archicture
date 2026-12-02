"""Bypass attempts: calls made straight to the ERP write API, without the MCP server.

The ERP hands every bearer token to this component's ``TokenValidator``. A worker token goes
through the same grant and policy checks and is recorded as a ``PolicyDecision``; anything that
claims to be the enforcement point's own channel must carry its MAC.
"""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import unittest

from services.erp_mcp.tests.helpers import ROOT_ACTIONS, PepCase, create_args, http_call, mcp_call

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def erp_body(key="k-1", vendor="V-100", unit=15000, **over):
    body = {"vendor_id": vendor, "currency": "USD", "idempotency_key": key,
            "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": unit}]}
    body.update(over)
    return body


class DirectErp(PepCase):
    def erp(self, method, path, token=None, body=None, raw=None):
        return http_call(self.tb.erp_write_url, method, path, token, body, raw)

    def erp_denials(self):
        return http_call(self.tb.erp_audit_url, "GET", "/audit/denials", self.tb.erp_audit_token)[1]["records"]

    def test_no_token(self):
        before, decisions = self.orders(), self.decisions()
        status, out = self.erp("POST", "/purchase-orders", None, erp_body())
        self.assertEqual((status, out["error"]), (401, "missing_token"))
        self.assertEqual(self.orders(), before)
        self.assertEqual(self.erp_denials()[-1]["reason"], "missing_token")
        # The ERP refuses a request without a bearer token before it consults the validator, so the
        # record of this refusal is the ERP's own denial entry; there is no PolicyDecision for it.
        self.assertEqual(self.decisions(), decisions)

    def test_unknown_token(self):
        before = self.orders()
        dec = self.assert_direct_denied(self.erp("POST", "/purchase-orders", "made-up-token", erp_body()),
                                        401, "token_validation", "token.unknown", before)
        self.assertIsNone(dec["grant_id"])
        self.assertEqual(self.erp_denials()[-1]["reason"], "token.unknown")

    def test_worker_token_for_a_permitted_action_passes_the_same_checks_and_is_recorded(self):
        _, grant, token = self.worker()
        status, out = self.erp("POST", "/purchase-orders", token, erp_body())
        self.assertEqual(status, 201, out)
        po = out["purchase_order"]
        self.assertEqual((po["stamped_grant_id"], po["stamped_task_id"], po["stamped_principal"]),
                         (grant["grant_id"], "task-1", "worker-ts"))
        dec = self.decisions()[-1]
        self.decision(dec["decision_id"])
        self.assertEqual((dec["decision"], dec["action"], dec["grant_id"], dec["context"]["path"]),
                         ("allow", "po.create", grant["grant_id"], "erp_direct"))
        self.assertEqual(dec["resource"]["total_minor"], 45000)
        # counted against the budget like any other allowed call
        self.assertEqual(self.tb.authz_call("erp-mcp", "POST", "/introspect", {"token": token})[1]["calls_used"], 1)
        status, out = self.erp("POST", "/purchase-orders/%s/submit" % po["po_id"], token)
        self.assertEqual((status, out["purchase_order"]["status"]), (200, "submitted"))
        self.assertEqual(self.decisions()[-1]["action"], "po.submit")

    def test_worker_token_for_a_forbidden_action(self):
        _, grant, token = self.worker()
        po_id = self.erp("POST", "/purchase-orders", token, erp_body())[1]["purchase_order"]["po_id"]
        before = self.orders()
        dec = self.assert_direct_denied(self.erp("POST", "/purchase-orders/%s/cancel" % po_id, token),
                                        403, "policy", "policy.action_not_permitted", before)
        self.assertEqual(dec["grant_id"], grant["grant_id"])
        self.assertEqual(self.erp_denials()[-1]["reason"], "policy.no_permit")

    def test_worker_token_outside_its_limits(self):
        _, grant, token = self.worker()
        before = self.orders()
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, erp_body(vendor="V-101")),
                                  403, "policy", "policy.vendor_not_allowed", before)
        over = erp_body(lines=[{"sku": "S", "qty": 1, "unit_price_minor": 45001}])
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, over),
                                  403, "policy", "policy.amount_over_limit", before)
        at = erp_body(lines=[{"sku": "S", "qty": 1, "unit_price_minor": 45000}])
        self.assertEqual(self.erp("POST", "/purchase-orders", token, at)[0], 201)

    def test_worker_token_with_unusable_body(self):
        _, grant, token = self.worker()
        before = self.orders()
        raw = b'{"vendor_id":"V-100","currency":"USD","idempotency_key":"k","lines":[{"sku":"S","qty":2.5,"unit_price_minor":10}]}'
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, raw=raw), 403, "policy", "args.invalid", before)
        neg = erp_body(lines=[{"sku": "S", "qty": -1, "unit_price_minor": 10}])
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, neg), 403, "policy", "args.invalid", before)
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, raw=b"not json"),
                                  403, "policy", "args.invalid", before)

    def test_revoked_expired_and_exhausted_tokens(self):
        _, grant, token = self.worker(max_calls=1)
        self.assertEqual(self.erp("POST", "/purchase-orders", token, erp_body())[0], 201)
        before = self.orders()
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, erp_body(key="k-2")),
                                  403, "grant_check", "grant.call_budget_exhausted", before)
        self.tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % grant["grant_id"])
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token, erp_body(key="k-3")),
                                  403, "grant_check", "grant.revoked", before)
        _, grant2, token2 = self.worker("task-2", ttl_s=30)
        self.tb.clock.advance(31)
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", token2, erp_body(key="k-4")),
                                  403, "grant_check", "grant.expired", before)

    def test_another_tasks_order(self):
        _, grant1, token1 = self.worker("task-1")
        po_id = self.erp("POST", "/purchase-orders", token1, erp_body())[1]["purchase_order"]["po_id"]
        root2 = self.root("task-2")
        grant2 = self.child(root2, delegate="rogue", permitted_actions=ROOT_ACTIONS[1:])
        token2 = self.tb.redeem("rogue", grant2["grant_id"], "erp-mcp")
        before = self.orders()
        for method, path in (("POST", "/purchase-orders/%s/submit" % po_id), ("POST", "/purchase-orders/%s/cancel" % po_id),
                             ("GET", "/purchase-orders/%s" % po_id)):
            self.assert_direct_denied(self.erp(method, path, token2), 403, "policy", "policy.task_mismatch", before)

    def test_body_supplied_stamp_fields(self):
        root, grant, token = self.worker()
        before = self.orders()
        for extra in ({"stamped_grant_id": root["grant_id"]}, {"grant_id": "g"}, {"task_id": "task-other"},
                      {"stamped_principal": "requester-1"}):
            status, out = self.erp("POST", "/purchase-orders", token, erp_body(**extra))
            self.assertEqual((status, out["error"]), (400, "stamp_fields_forbidden"))
            self.assertEqual(self.erp_denials()[-1]["reason"], "stamp_injection")
            self.assertEqual(self.orders(), before)
            # The validator never sees the body's extra keys; its decision covers the action, vendor
            # and total only. The refusal of the stamp is the ERP's own and is in the ERP's denials.
            dec = self.decisions()[-1]
            self.assertEqual((dec["decision"], dec["context"]["path"]), ("allow", "erp_direct"))

    # ----- the enforcement point's own channel -----

    def forge(self, payload: dict, key: bytes) -> str:
        blob = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        mac = base64.urlsafe_b64encode(hmac.new(key, blob.encode(), hashlib.sha256).digest()).decode().rstrip("=")
        return "pepctx.%s.%s" % (blob, mac)

    def test_forged_on_behalf_of_context(self):
        _, grant, token = self.worker()
        before = self.orders()
        claim = {"v": 1, "iss": "erp-mcp", "principal_id": "requester-1", "grant_id": "grant-forged", "task_id": "task-9",
                 "action": "po.create", "po_id": None, "binding": {"vendor_id": "V-104", "currency": "USD", "total_minor": 9999999},
                 "decision_id": "dec-forged", "exp": time.time() + 60, "nonce": "n-1"}
        body = erp_body(vendor="V-104", lines=[{"sku": "S", "qty": 1, "unit_price_minor": 9999999}])
        forgeries = [
            self.forge(claim, b"guessed-key"),                              # signed with a key the worker made up
            self.forge(claim, token.encode()),                              # signed with the worker's own token
            self.forge(claim, self.tb.client_secrets["worker-ts"].encode()),  # ... or its client secret
            "pepctx.%s." % base64.urlsafe_b64encode(json.dumps(claim).encode()).decode().rstrip("="),   # no MAC
            "pepctx.e30.e30", "pepctx.", "pepctx.!!!.???", "pepctx.a.b.c",
            "pepctx." + token,                                              # a real worker token with the prefix
        ]
        for forged in forgeries:
            dec = self.assert_direct_denied(self.erp("POST", "/purchase-orders", forged, body),
                                            401, "token_validation", "pep_context.invalid", before)
            self.assertIsNone(dec["grant_id"], "nothing in a forged context is believed")
            self.assertNotEqual(dec["principal"]["principal_id"], "requester-1")
        self.assertEqual(self.erp_denials()[-1]["reason"], "pep_context.invalid")

    def test_genuine_context_is_single_use_bound_and_short_lived(self):
        _, grant, token = self.worker()
        caller = {"principal_id": "worker-ts", "grant_id": grant["grant_id"], "task_id": "task-1"}
        binding = {"vendor_id": "V-100", "currency": "USD", "total_minor": 45000}
        sign = self.tb.enforcer.sign_context     # what the MCP server uses; a worker has no access to it
        before = self.orders()

        # bound to the action and the request: a context for one order cannot carry another
        ctx = sign(caller, "po.create", None, binding, "dec-test-1")
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", ctx, erp_body(vendor="V-104")),
                                  401, "token_validation", "pep_context.invalid", before)
        ctx = sign(caller, "po.read", "PO-1", None, "dec-test-2")
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", ctx, erp_body()),
                                  401, "token_validation", "pep_context.invalid", before)

        # short-lived
        ctx = sign(caller, "po.create", None, binding, "dec-test-3")
        self.tb.clock.advance(120)
        self.assert_direct_denied(self.erp("POST", "/purchase-orders", ctx, erp_body()),
                                  401, "token_validation", "pep_context.invalid", before)

        # accepted once, then refused when replayed
        ctx = sign(caller, "po.create", None, binding, "dec-test-4")
        self.assertEqual(self.erp("POST", "/purchase-orders", ctx, erp_body())[0], 201)
        after = self.orders()
        self.assertEqual(len(after), 1)
        dec = self.assert_direct_denied(self.erp("POST", "/purchase-orders", ctx, erp_body(key="k-2")),
                                        401, "token_validation", "pep_context.invalid", after)
        self.assertIn("pep_context.replayed", dec["reason_codes"])

    def test_mcp_path_writes_exactly_one_decision_per_call(self):
        _, grant, token = self.worker()
        po_id = mcp_call(self.tb.mcp_url, token, "po_create", create_args()).structured_content["purchase_order"]["po_id"]
        mcp_call(self.tb.mcp_url, token, "po_submit", {"po_id": po_id})
        self.assertEqual([(d["action"], d["context"]["path"]) for d in self.decisions()],
                         [("po.create", "mcp"), ("po.submit", "mcp")])
        self.assertEqual(self.erp_denials(), [])


class ValidatorFactory(unittest.TestCase):
    """``python -m services.sor_erp --validator services.erp_mcp.validator:from_env`` in its own process."""

    def test_erp_process_with_the_validator_refuses_and_allows(self):
        from services.authz import AuthzServer
        from services.authz.tests.helpers import call, make_principals
        principals = make_principals()
        authz = AuthzServer(principals).start()
        self.addCleanup(authz.stop)
        env = dict(os.environ, SOR_ERP_AUDIT_TOKEN="audit-token-for-this-test", AA_AUTHZ_URL=authz.url,
                   AA_PEP_CLIENT_SECRET=principals["erp-mcp"]["secret"], AA_PEP_SERVICE_KEY=os.urandom(32).hex(),
                   AA_DECISION_AUDIT_TOKEN="decision-audit-token-for-this-test", AA_DECISION_AUDIT_PORT="0")
        proc = subprocess.Popen([sys.executable, "-m", "services.sor_erp", "--validator",
                                 "services.erp_mcp.validator:from_env"], cwd=REPO, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        self.addCleanup(proc.wait, 10)
        self.addCleanup(proc.terminate)
        self.addCleanup(lambda: (proc.stdout.close(), proc.stderr.close()))
        info = json.loads(proc.stdout.readline())
        erp_url = "http://127.0.0.1:%d" % info["write_port"]

        def as_(who, method, path, body=None):
            return call(authz.url, method, path, who, principals[who]["secret"], body)

        root = as_("requester-1", "POST", "/grants", {
            "task_id": "task-1", "delegate": "worker-ts", "audience": "erp-mcp", "ttl_s": 120, "max_calls": 2,
            "permitted_actions": [{"action": "po.create", "resource_type": "purchase_order",
                                   "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000}}]})[1]["grant"]
        token = as_("worker-ts", "POST", "/token", {"grant_type": "grant_redemption", "grant_id": root["grant_id"],
                                                    "audience": "erp-mcp"})[1]["access_token"]
        self.assertEqual(http_call(erp_url, "POST", "/purchase-orders", "made-up", erp_body())[0], 401)
        self.assertEqual(http_call(erp_url, "POST", "/purchase-orders", token, erp_body(vendor="V-101"))[0], 403)
        status, out = http_call(erp_url, "POST", "/purchase-orders", token, erp_body())
        self.assertEqual(status, 201, out)
        self.assertEqual(out["purchase_order"]["stamped_grant_id"], root["grant_id"])


if __name__ == "__main__":
    unittest.main()
