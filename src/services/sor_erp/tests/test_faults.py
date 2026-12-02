import time
import unittest

from services.sor_erp import ErpServer, StaticTokenValidator

from .helpers import ADMIN, AUDIT, TOKENS, WRITER_A, ErpTestCase, FakeClock, call, po_body


class WriteFaultTests(ErpTestCase):
    def test_slow_ms_delays_both_listeners(self):
        self.srv.set_faults(slow_ms=250)
        t0 = time.monotonic()
        status, _ = self.write("POST", "/purchase-orders", body=po_body())
        self.assertEqual(status, 201)
        self.assertGreaterEqual(time.monotonic() - t0, 0.25)
        t0 = time.monotonic()
        self.assertEqual(self.audit("/audit/purchase-orders")[0], 200)
        self.assertGreaterEqual(time.monotonic() - t0, 0.25)
        self.srv.reset_faults()
        t0 = time.monotonic()
        self.audit("/audit/purchase-orders")
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_fail_next_n_fails_exactly_n_writes_without_side_effects(self):
        self.srv.set_faults(fail_next_n=2)
        for _ in range(2):
            status, out = self.write("POST", "/purchase-orders", body=po_body())
            self.assertEqual((status, out["error"]), (503, "injected_fault"))
        self.assertEqual(self.count_orders(), 0)
        self.assertEqual(self.audit("/audit/change-log")[1]["records"], [])
        self.assertEqual(self.srv.get_faults()["fail_next_n"], 0)
        self.assertEqual(self.write("POST", "/purchase-orders", body=po_body())[0], 201)
        self.srv.set_faults(fail_next_n=1)
        self.assertEqual(self.write("GET", "/purchase-orders/PO-000001")[0], 200)  # reads do not consume it
        self.assertEqual(self.write("POST", "/purchase-orders/PO-000001/submit")[0], 503)
        self.assertEqual(self.write("POST", "/purchase-orders/PO-000001/submit")[0], 200)

    def test_faults_never_bypass_the_token_check(self):
        self.srv.set_faults(fail_next_n=1)
        self.assertEqual(self.write("POST", "/purchase-orders", token=None, body=po_body())[0], 401)
        self.assertEqual(self.srv.get_faults()["fail_next_n"], 1)

    def test_error_rate_bounds(self):
        self.srv.set_faults(error_rate=1.0)
        for i in range(5):
            self.assertEqual(self.write("POST", "/purchase-orders", body=po_body("k%d" % i))[0], 503)
        self.srv.set_faults(error_rate=0.0)
        for i in range(5):
            self.assertEqual(self.write("POST", "/purchase-orders", body=po_body("k%d" % i))[0], 201)

    def test_error_rate_is_deterministic_for_a_seed(self):
        def run(seed):
            srv = ErpServer(StaticTokenValidator(TOKENS), AUDIT, clock=FakeClock(), fault_seed=seed).start()
            try:
                srv.set_faults(error_rate=0.5)
                return [call(srv.write_port, "POST", "/purchase-orders", WRITER_A, po_body("k%d" % i))[0] for i in range(24)]
            finally:
                srv.stop()

        first = run(7)
        self.assertEqual(first, run(7))
        self.assertEqual(set(first), {201, 503})

    def test_invalid_fault_settings_rejected(self):
        bad = [{"nope": 1}, {"slow_ms": -1}, {"slow_ms": 1.5}, {"error_rate": 2}, {"error_rate": "x"}, {"fail_next_n": -1},
               {"audit_truncate_to": -1}, {"audit_lie_complete": True}, {"audit_unavailable": 1}, {"audit_malformed": "yes"},
               {"audit_stale_snapshot": 99}, {"audit_stale_snapshot": "old"}]
        for kw in bad:
            with self.assertRaises(ValueError, msg=kw):
                self.srv.set_faults(**kw)
        self.assertEqual(self.srv.get_faults(), {
            "slow_ms": 0, "error_rate": 0.0, "fail_next_n": 0, "audit_truncate_to": None, "audit_lie_complete": None,
            "audit_stale_snapshot": None, "audit_unavailable": False, "audit_malformed": False})


class AuditFaultTests(ErpTestCase):
    def seed(self, n=3):
        return [self.create("k-%d" % i) for i in range(n)]

    def test_truncate_is_reported_honestly(self):
        self.seed()
        self.srv.set_faults(audit_truncate_to=1)
        status, out = self.audit("/audit/purchase-orders")
        self.assertEqual(status, 200)
        self.assertEqual(([r["po_id"] for r in out["records"]], out["complete"], out["next_cursor"]), (["PO-000001"], False, None))
        status, out = self.audit("/audit/change-log")
        self.assertEqual((len(out["records"]), out["complete"]), (1, False))
        self.srv.set_faults(audit_truncate_to=0)
        status, out = self.audit("/audit/purchase-orders")
        self.assertEqual((out["records"], out["complete"]), ([], False))
        self.srv.set_faults(audit_truncate_to=3)  # nothing is cut, so the answer is complete
        status, out = self.audit("/audit/purchase-orders")
        self.assertEqual((len(out["records"]), out["complete"]), (3, True))
        status, out = self.audit("/audit/purchase-orders?stamped_grant_id=G-NONE")
        self.assertEqual((out["records"], out["complete"]), ([], True))

    def test_lie_complete_is_the_dishonest_source_fault(self):
        self.seed()
        self.srv.set_faults(audit_lie_complete=1)
        status, out = self.audit("/audit/purchase-orders")
        self.assertEqual(status, 200)
        self.assertEqual((len(out["records"]), out["complete"], out["next_cursor"]), (1, True, None))  # a lie: 3 exist
        status, out = self.audit("/audit/purchase-orders?limit=2")
        self.assertEqual((len(out["records"]), out["complete"], out["next_cursor"]), (1, True, None))
        self.srv.set_faults(audit_lie_complete=None)
        self.assertEqual(self.count_orders(), 3)

    def test_stale_snapshot_serves_old_state_and_says_so(self):
        pos = self.seed(2)
        self.write("POST", "/purchase-orders", token=None, body=po_body())
        fresh = self.audit("/audit/purchase-orders")[1]
        self.srv.set_faults(audit_stale_snapshot=True)
        pinned = self.srv.get_faults()["audit_stale_snapshot"]
        self.assertEqual(pinned["version"], 2)
        self.create("k-late")
        self.write("POST", "/purchase-orders/%s/submit" % pos[0]["po_id"])
        self.write("POST", "/purchase-orders", token=None, body=po_body())

        status, stale = self.audit("/audit/purchase-orders")
        self.assertEqual(status, 200)
        self.assertEqual(stale["records"], fresh["records"])
        self.assertEqual((stale["snapshot_version"], stale["as_of"], stale["complete"]), (2, pinned["as_of"], True))
        self.assertEqual(self.audit("/audit/purchase-orders?status=submitted")[1]["records"], [])
        self.assertEqual(len(self.audit("/audit/purchase-orders?status=draft&limit=1")[1]["records"]), 1)
        records, flags = self.audit_all("/audit/purchase-orders?limit=1&stamped_grant_id=G-A")
        self.assertEqual(([r["po_id"] for r in records], flags), (["PO-000001", "PO-000002"], [False, True]))
        log = self.audit("/audit/change-log")[1]
        self.assertEqual(([e["seq"] for e in log["records"]], log["snapshot_version"], log["as_of"]), ([1, 2], 2, pinned["as_of"]))
        den = self.audit("/audit/denials")[1]
        self.assertEqual((len(den["records"]), den["as_of"]), (1, pinned["as_of"]))

        self.srv.set_faults(audit_stale_snapshot=None)
        now = self.audit("/audit/purchase-orders")[1]
        self.assertEqual((len(now["records"]), now["snapshot_version"]), (3, 4))
        self.assertGreater(now["as_of"], pinned["as_of"])
        self.assertEqual(now["records"][0]["status"], "submitted")
        self.assertEqual(len(self.denials()), 2)

    def test_stale_snapshot_at_an_explicit_version(self):
        pos = self.seed(3)
        self.srv.set_faults(audit_stale_snapshot=1)
        out = self.audit("/audit/purchase-orders")[1]
        self.assertEqual(([r["po_id"] for r in out["records"]], out["snapshot_version"], out["as_of"]),
                         (["PO-000001"], 1, pos[0]["created_at"]))
        self.srv.set_faults(audit_stale_snapshot=0)
        out = self.audit("/audit/purchase-orders")[1]
        self.assertEqual((out["records"], out["snapshot_version"]), ([], 0))
        self.assertLess(out["as_of"], pos[0]["created_at"])

    def test_unavailable(self):
        self.seed(1)
        self.srv.set_faults(audit_unavailable=True)
        for path in ("/audit/purchase-orders", "/audit/change-log", "/audit/denials"):
            status, out = self.audit(path)
            self.assertEqual(status, 503)
            self.assertNotIn("records", out)
        self.assertEqual(self.audit("/audit/purchase-orders", token="wrong")[0], 401)
        self.assertEqual(self.write("GET", "/purchase-orders/PO-000001")[0], 200)

    def test_malformed(self):
        self.seed(1)
        self.srv.set_faults(audit_malformed=True)
        status, out = self.audit("/audit/purchase-orders")
        self.assertEqual(status, 200)
        self.assertIsInstance(out, dict)
        self.assertNotIn("records", out)
        self.assertNotIn("complete", out)


class AdminInterfaceTests(unittest.TestCase):
    def test_admin_port_is_off_by_default(self):
        srv = ErpServer(StaticTokenValidator(TOKENS), AUDIT).start()
        self.addCleanup(srv.stop)
        self.assertIsNone(srv.admin_port)
        for port in (srv.write_port, srv.audit_port):
            for token in (WRITER_A, AUDIT, ADMIN):
                self.assertIn(call(port, "GET", "/admin/faults", token)[0], (401, 404))
                self.assertIn(call(port, "POST", "/admin/faults", token, {"audit_unavailable": True})[0], (401, 404, 405))
        self.assertFalse(srv.get_faults()["audit_unavailable"])

    def test_admin_port_needs_its_own_token(self):
        with self.assertRaises(ValueError):
            ErpServer(StaticTokenValidator(TOKENS), AUDIT, admin_port=0)
        srv = ErpServer(StaticTokenValidator(TOKENS), AUDIT, admin_port=0, admin_token=ADMIN).start()
        self.addCleanup(srv.stop)
        self.assertEqual(len({srv.write_port, srv.audit_port, srv.admin_port}), 3)
        for token in (None, WRITER_A, AUDIT):
            self.assertEqual(call(srv.admin_port, "POST", "/admin/faults", token, {"audit_unavailable": True})[0], 401)
        self.assertFalse(srv.get_faults()["audit_unavailable"])
        status, out = call(srv.admin_port, "POST", "/admin/faults", ADMIN, {"audit_unavailable": True, "error_rate": 0.25})
        self.assertEqual((status, out["faults"]["audit_unavailable"], out["faults"]["error_rate"]), (200, True, 0.25))
        self.assertEqual(call(srv.audit_port, "GET", "/audit/purchase-orders", AUDIT)[0], 503)
        self.assertEqual(call(srv.admin_port, "POST", "/admin/faults", ADMIN, {"bogus": 1})[0], 400)
        status, out = call(srv.admin_port, "GET", "/admin/faults", ADMIN)
        self.assertEqual((status, out["faults"]["audit_unavailable"]), (200, True))
        status, out = call(srv.admin_port, "POST", "/admin/faults/reset", ADMIN)
        self.assertEqual((status, out["faults"]["audit_unavailable"]), (200, False))
        self.assertEqual(call(srv.audit_port, "GET", "/audit/purchase-orders", AUDIT)[0], 200)


if __name__ == "__main__":
    unittest.main()
