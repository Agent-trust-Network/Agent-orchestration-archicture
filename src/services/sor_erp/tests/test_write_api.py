import hashlib
import re
import unittest

from services.sor_erp import CallerContext, Denied, ErpServer, TokenValidator

from .helpers import AUDIT, PO_TOTAL, READ_ONLY, WRITER_A, WRITER_B, ErpTestCase, FakeClock, call, po_body

RFC3339_UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")


class CreateAndReadTests(ErpTestCase):
    def test_create_returns_stamped_record(self):
        status, out = self.write("POST", "/purchase-orders", body=po_body())
        self.assertEqual(status, 201, out)
        po = out["purchase_order"]
        self.assertEqual(po["po_id"], "PO-000001")
        self.assertEqual(po["vendor_id"], "V-100")
        self.assertEqual(po["currency"], "USD")
        self.assertEqual(po["total_minor"], PO_TOTAL)
        self.assertIs(type(po["total_minor"]), int)
        self.assertEqual(po["status"], "draft")
        self.assertEqual(po["version"], 1)
        self.assertEqual(po["idempotency_key"], "k-1")
        self.assertEqual(po["stamped_grant_id"], "G-A")
        self.assertEqual(po["stamped_task_id"], "T-A")
        self.assertEqual(po["stamped_principal"], "agent:worker-a")
        self.assertRegex(po["created_at"], RFC3339_UTC)
        self.assertEqual(po["created_at"], po["updated_at"])
        self.assertEqual(len(po["lines"]), 2)

    def test_po_ids_are_deterministic(self):
        self.assertEqual([self.create("a")["po_id"], self.create("b")["po_id"]], ["PO-000001", "PO-000002"])

    def test_matching_client_total_is_accepted_and_mismatch_rejected(self):
        status, _ = self.write("POST", "/purchase-orders", body=po_body(total_minor=PO_TOTAL))
        self.assertEqual(status, 201)
        status, out = self.write("POST", "/purchase-orders", body=po_body("k-2", total_minor=PO_TOTAL + 1))
        self.assertEqual((status, out["error"]), (400, "total_mismatch"))
        self.assertEqual(self.count_orders(), 1)

    def test_get_returns_record_and_needs_token(self):
        po = self.create()
        status, out = self.write("GET", "/purchase-orders/" + po["po_id"], READ_ONLY)
        self.assertEqual(status, 200)
        self.assertEqual(out["purchase_order"], po)
        status, _ = self.write("GET", "/purchase-orders/" + po["po_id"], token=None)
        self.assertEqual(status, 401)
        status, _ = self.write("GET", "/purchase-orders/PO-999999")
        self.assertEqual(status, 404)

    def test_submit_and_cancel_transitions(self):
        po = self.create()
        path = "/purchase-orders/" + po["po_id"]
        status, out = self.write("POST", path + "/submit")
        self.assertEqual(status, 200, out)
        sub = out["purchase_order"]
        self.assertEqual((sub["status"], sub["version"]), ("submitted", 2))
        self.assertGreater(sub["updated_at"], po["updated_at"])
        self.assertEqual(sub["created_at"], po["created_at"])
        status, out = self.write("POST", path + "/submit")
        self.assertEqual((status, out["error"]), (409, "invalid_transition"))
        status, out = self.write("POST", path + "/cancel")
        self.assertEqual((status, out["purchase_order"]["status"], out["purchase_order"]["version"]), (200, "cancelled", 3))
        for verb in ("submit", "cancel"):
            status, out = self.write("POST", path + "/" + verb)
            self.assertEqual((status, out["error"]), (409, "invalid_transition"))
        status, _ = self.write("POST", "/purchase-orders/PO-000042/submit")
        self.assertEqual(status, 404)

    def test_other_methods_and_paths_refused(self):
        po = self.create()
        for method in ("PUT", "DELETE", "PATCH"):
            status, _ = self.write(method, "/purchase-orders/" + po["po_id"], body={})
            self.assertEqual(status, 405, method)
        self.assertEqual(self.write("GET", "/purchase-orders")[0], 405)
        self.assertEqual(self.write("GET", "/nope")[0], 404)
        self.assertEqual(self.write("GET", "/audit/purchase-orders")[0], 404)


class TokenTests(ErpTestCase):
    def assert_refused(self, status_expected, reason, fingerprint, **kw):
        status, out = call(self.srv.write_port, "POST", "/purchase-orders", body=po_body(), **kw)
        self.assertEqual(status, status_expected, out)
        self.assertEqual(self.count_orders(), 0)
        d = self.denials()
        self.assertEqual(len(d), 1)
        self.assertEqual((d[0]["reason"], d[0]["action"], d[0]["token_fingerprint"]), (reason, "po.create", fingerprint))
        self.assertRegex(d[0]["at"], RFC3339_UTC)

    def test_missing_token_refused_and_logged(self):
        self.assert_refused(401, "missing_token", None)

    def test_non_bearer_scheme_refused(self):
        self.assert_refused(401, "missing_token", None, headers={"Authorization": "Basic abc"})

    def test_unknown_token_refused_and_logged_by_fingerprint_only(self):
        token = "tok-unknown-zzz-secret"
        fp = hashlib.sha256(token.encode()).hexdigest()[:8]
        self.assert_refused(401, "unknown_token", fp, token=token)
        with open(self.srv.db_path, "rb") as f:  # committed rows are in the main database file
            self.assertNotIn(token.encode(), f.read())

    def test_action_not_allowed_refused_and_logged(self):
        fp = hashlib.sha256(READ_ONLY.encode()).hexdigest()[:8]
        self.assert_refused(403, "action_not_allowed", fp, token=READ_ONLY)

    def test_audit_token_is_not_a_write_credential(self):
        fp = hashlib.sha256(AUDIT.encode()).hexdigest()[:8]
        self.assert_refused(401, "unknown_token", fp, token=AUDIT)

    def test_submit_and_cancel_without_token_refused(self):
        po = self.create()
        for verb in ("submit", "cancel"):
            status, _ = self.write("POST", "/purchase-orders/%s/%s" % (po["po_id"], verb), token=None)
            self.assertEqual(status, 401)
        status, out = self.write("GET", "/purchase-orders/" + po["po_id"])
        self.assertEqual((out["purchase_order"]["status"], out["purchase_order"]["version"]), ("draft", 1))
        self.assertEqual([d["action"] for d in self.denials()], ["po.submit", "po.cancel"])


class StampInjectionTests(ErpTestCase):
    def test_stamp_fields_in_body_rejected(self):
        attempts = [
            {"stamped_grant_id": "G-B"},
            {"stamped_task_id": "T-B"},
            {"stamped_principal": "agent:worker-b"},
            {"grant_id": "G-B"},
            {"task_id": "T-B"},
            {"principal_id": "x"},
            {"Stamped_Grant_Id": "G-B"},
            {"lines": [{"sku": "W", "qty": 1, "unit_price_minor": 1, "stamped_grant_id": "G-B"}]},
        ]
        for i, extra in enumerate(attempts):
            status, out = self.write("POST", "/purchase-orders", body=po_body("k-%d" % i, **extra))
            self.assertEqual((status, out["error"]), (400, "stamp_fields_forbidden"), extra)
        self.assertEqual(self.count_orders(), 0)
        d = self.denials()
        self.assertEqual(len(d), len(attempts))
        self.assertEqual({x["reason"] for x in d}, {"stamp_injection"})

    def test_stamp_fields_on_transition_rejected(self):
        po = self.create()
        status, out = self.write("POST", "/purchase-orders/%s/submit" % po["po_id"], body={"stamped_grant_id": "G-B"})
        self.assertEqual((status, out["error"]), (400, "stamp_fields_forbidden"))
        status, out = self.write("POST", "/purchase-orders/%s/submit" % po["po_id"], body={"note": "x"})
        self.assertEqual((status, out["error"]), (400, "unexpected_body"))
        status, out = self.write("GET", "/purchase-orders/" + po["po_id"])
        self.assertEqual(out["purchase_order"]["status"], "draft")

    def test_headers_and_query_cannot_set_stamps(self):
        headers = {"X-Stamped-Grant-Id": "G-B", "X-Grant-Id": "G-B", "X-Task-Id": "T-B", "X-Principal": "evil"}
        status, out = self.write("POST", "/purchase-orders", body=po_body(), headers=headers)
        self.assertEqual(status, 201)
        po = out["purchase_order"]
        self.assertEqual((po["stamped_grant_id"], po["stamped_task_id"], po["stamped_principal"]), ("G-A", "T-A", "agent:worker-a"))
        status, out = self.write("POST", "/purchase-orders?stamped_grant_id=G-B", body=po_body("k-2"))
        self.assertEqual((status, out["error"]), (400, "unexpected_query"))
        self.assertEqual(self.count_orders(), 1)

    def test_change_log_stamp_is_the_acting_caller(self):
        po = self.create(token=WRITER_A)
        self.write("POST", "/purchase-orders/%s/submit" % po["po_id"], WRITER_B)
        log = self.audit_all("/audit/change-log")[0]
        self.assertEqual([(e["kind"], e["stamped_grant_id"], e["stamped_principal"]) for e in log],
                         [("created", "G-A", "agent:worker-a"), ("submitted", "G-B", "agent:worker-b")])
        self.assertEqual(log[1]["after"]["stamped_grant_id"], "G-A")  # the order stays bound to its creating grant


class BodyValidationTests(ErpTestCase):
    def assert_bad(self, error, body=None, raw=None):
        status, out = self.write("POST", "/purchase-orders", body=body, raw=raw)
        self.assertEqual((status, out["error"]), (400, error), out)
        self.assertEqual(self.count_orders(), 0)

    def test_floats_rejected_everywhere(self):
        line = {"sku": "W", "qty": 1, "unit_price_minor": 100}
        self.assert_bad("floats_not_allowed", po_body(total_minor=2550.0))
        self.assert_bad("floats_not_allowed", po_body(lines=[dict(line, unit_price_minor=1.5)]))
        self.assert_bad("floats_not_allowed", po_body(lines=[dict(line, qty=1.0)]))
        self.assert_bad("floats_not_allowed", raw=b'{"vendor_id":"V-100","currency":"USD","idempotency_key":"k","lines":[{"sku":"W","qty":1e2,"unit_price_minor":1}]}')
        self.assert_bad("floats_not_allowed", raw=b'{"vendor_id":"V-100","currency":"USD","idempotency_key":"k","lines":[{"sku":"W","qty":1,"unit_price_minor":NaN}]}')

    def test_non_integer_money_rejected(self):
        line = {"sku": "W", "qty": 1, "unit_price_minor": 100}
        for bad in ("100", True, None, -1):
            self.assert_bad("invalid_field", po_body(lines=[dict(line, unit_price_minor=bad)]))
        for bad in ("1", True, 0, -3):
            self.assert_bad("invalid_field", po_body(lines=[dict(line, qty=bad)]))
        self.assert_bad("invalid_field", po_body(total_minor="2550"))
        self.assert_bad("invalid_field", po_body(lines=[dict(line, unit_price_minor=10 ** 12, qty=10 ** 9)]))

    def test_shape_errors(self):
        self.assert_bad("invalid_json", raw=b"{not json")
        self.assert_bad("invalid_json", raw=b'{"vendor_id":"V-100","vendor_id":"V-101"}')
        self.assert_bad("body_must_be_object", raw=b"[1]")
        self.assert_bad("body_must_be_object", raw=b"")
        self.assert_bad("unknown_field", po_body(status="submitted"))
        self.assert_bad("unknown_field", po_body(po_id="PO-000009"))
        self.assert_bad("unknown_field", po_body(version=7))
        self.assert_bad("unknown_field", po_body(lines=[{"sku": "W", "qty": 1, "unit_price_minor": 1, "x": 1}]))
        self.assert_bad("unknown_vendor", po_body(vendor="V-999"))
        self.assert_bad("invalid_field", po_body(currency="usd"))
        self.assert_bad("invalid_field", po_body(lines=[]))
        body = po_body()
        del body["idempotency_key"]
        self.assert_bad("missing_field", body)

    def test_oversized_body_refused(self):
        status, out = self.write("POST", "/purchase-orders", raw=b" " * (70 * 1024))
        self.assertEqual(status, 413)
        self.assertEqual(self.count_orders(), 0)


class RecordingValidator(TokenValidator):
    def __init__(self):
        self.calls = []

    def validate(self, token, action, resource):
        self.calls.append((token, action, dict(resource)))
        if token != "good":
            raise Denied("nope", status=401)
        return CallerContext("p", "G-X", "T-X")


class BrokenValidator(TokenValidator):
    def __init__(self, mode):
        self.mode = mode

    def validate(self, token, action, resource):
        if self.mode == "raise":
            raise RuntimeError("boom")
        if self.mode == "dict":
            return {"principal_id": "p", "grant_id": "g", "task_id": "t"}
        return CallerContext("p", "", "t")


class PluggableValidatorTests(unittest.TestCase):
    def start(self, validator):
        srv = ErpServer(validator=validator, audit_token=AUDIT, clock=FakeClock()).start()
        self.addCleanup(srv.stop)
        return srv

    def test_validator_sees_action_and_resource_and_supplies_stamps(self):
        v = RecordingValidator()
        srv = self.start(v)
        status, out = call(srv.write_port, "POST", "/purchase-orders", "good", po_body())
        self.assertEqual(status, 201)
        po = out["purchase_order"]
        self.assertEqual((po["stamped_grant_id"], po["stamped_task_id"], po["stamped_principal"]), ("G-X", "T-X", "p"))
        call(srv.write_port, "POST", "/purchase-orders/PO-000001/submit", "good")
        call(srv.write_port, "GET", "/purchase-orders/PO-000001", "good")
        call(srv.write_port, "POST", "/purchase-orders/PO-000001/cancel", "bad")
        self.assertEqual([c[1] for c in v.calls], ["po.create", "po.submit", "po.read", "po.cancel"])
        create_res = v.calls[0][2]
        self.assertEqual((create_res["type"], create_res["po_id"], create_res["vendor_id"], create_res["total_minor"]),
                         ("purchase_order", None, "V-100", PO_TOTAL))
        submit_res = v.calls[1][2]
        self.assertEqual((submit_res["po_id"], submit_res["exists"], submit_res["status"], submit_res["stamped_grant_id"]),
                         ("PO-000001", True, "draft", "G-X"))
        self.assertEqual(call(srv.write_port, "GET", "/purchase-orders/PO-000001", "good")[1]["purchase_order"]["status"], "submitted")

    def test_validator_failures_fail_closed(self):
        for mode in ("raise", "dict", "empty"):
            srv = self.start(BrokenValidator(mode))
            status, out = call(srv.write_port, "POST", "/purchase-orders", "anything", po_body())
            self.assertEqual((status, out["error"]), (503, "validator_error"), mode)
            status, out = call(srv.audit_port, "GET", "/audit/purchase-orders", AUDIT)
            self.assertEqual(out["records"], [])
            status, out = call(srv.audit_port, "GET", "/audit/denials", AUDIT)
            self.assertEqual([d["reason"] for d in out["records"]], ["validator_error"])


if __name__ == "__main__":
    unittest.main()
