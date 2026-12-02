import sqlite3
import unittest

from .helpers import AUDIT, WRITER_A, WRITER_B, ErpTestCase, call, po_body

KEYS = {"records", "complete", "next_cursor", "as_of", "snapshot_version"}


class AuditAccessTests(ErpTestCase):
    def test_needs_the_audit_credential(self):
        self.create()
        for path in ("/audit/purchase-orders", "/audit/change-log", "/audit/denials"):
            self.assertEqual(self.audit(path, token=None)[0], 401, path)
            self.assertEqual(self.audit(path, token=WRITER_A)[0], 401, path)
            self.assertEqual(self.audit(path, token="wrong")[0], 401, path)
            status, out = self.audit(path)
            self.assertEqual(status, 200)
            self.assertEqual(set(out), KEYS)

    def test_every_non_get_method_rejected_and_nothing_changes(self):
        self.create()
        before = [self.audit(p)[1]["records"] for p in ("/audit/purchase-orders", "/audit/change-log", "/audit/denials")]
        paths = ["/audit/purchase-orders", "/audit/change-log", "/audit/denials", "/purchase-orders",
                 "/purchase-orders/PO-000001/cancel", "/audit/purchase-orders/PO-000001"]
        for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "MKCOL"):
            for path in paths:
                for token in (AUDIT, WRITER_A):
                    status, _ = call(self.srv.audit_port, method, path, token, po_body("k-x"))
                    self.assertEqual(status, 405, (method, path))
        after = [self.audit(p)[1]["records"] for p in ("/audit/purchase-orders", "/audit/change-log", "/audit/denials")]
        self.assertEqual(before, after)

    def test_audit_connection_is_read_only(self):
        self.create()
        reader = self.srv._audit_httpd.reader
        statements = [
            "INSERT INTO denials(at, reason, action, token_fingerprint) VALUES ('x','x','x','x')",
            "UPDATE purchase_orders SET status='cancelled'",
            "DELETE FROM purchase_orders",
            "DROP TABLE vendors",
            "CREATE TABLE t(x)",
            "PRAGMA query_only=OFF; DELETE FROM purchase_orders",
        ]
        for sql in statements:
            conn = reader._connect()
            try:
                with self.assertRaises(sqlite3.OperationalError, msg=sql):
                    conn.executescript(sql)
            finally:
                conn.close()
        self.assertEqual(self.count_orders(), 1)

    def test_audit_listener_holds_no_write_handle(self):
        httpd = self.srv._audit_httpd
        self.assertFalse(hasattr(httpd, "store"))
        self.assertFalse(hasattr(httpd, "validator"))
        public = [n for n in dir(httpd.reader) if not n.startswith("_")]
        self.assertEqual([n for n in public if any(w in n for w in ("create", "record", "insert", "transition", "write"))], [])

    def test_logs_are_append_only_even_for_the_writer(self):
        self.create()
        self.write("POST", "/purchase-orders", token=None, body=po_body())
        conn = sqlite3.connect(self.srv.db_path)
        try:
            for sql in ("UPDATE change_log SET kind='cancelled'", "DELETE FROM change_log",
                        "UPDATE denials SET reason='x'", "DELETE FROM denials"):
                with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                    conn.execute(sql)
        finally:
            conn.close()


class AuditQueryTests(ErpTestCase):
    def seed(self):
        a1 = self.create("a1", WRITER_A, vendor="V-100")
        a2 = self.create("a2", WRITER_A, vendor="V-101")
        b1 = self.create("b1", WRITER_B, vendor="V-100")
        self.write("POST", "/purchase-orders/%s/submit" % a2["po_id"])
        self.write("POST", "/purchase-orders/%s/cancel" % b1["po_id"], WRITER_B)
        return a1, a2, b1

    def ids(self, query):
        status, out = self.audit("/audit/purchase-orders" + query)
        self.assertEqual(status, 200, out)
        self.assertTrue(out["complete"])
        self.assertIsNone(out["next_cursor"])
        return [r["po_id"] for r in out["records"]]

    def test_filters(self):
        a1, a2, b1 = self.seed()
        self.assertEqual(self.ids(""), ["PO-000001", "PO-000002", "PO-000003"])
        self.assertEqual(self.ids("?stamped_grant_id=G-A"), ["PO-000001", "PO-000002"])
        self.assertEqual(self.ids("?stamped_grant_id=G-B"), ["PO-000003"])
        self.assertEqual(self.ids("?stamped_grant_id=G-NONE"), [])
        self.assertEqual(self.ids("?vendor_id=V-100"), ["PO-000001", "PO-000003"])
        self.assertEqual(self.ids("?status=draft"), ["PO-000001"])
        self.assertEqual(self.ids("?status=submitted&stamped_grant_id=G-A"), ["PO-000002"])
        self.assertEqual(self.ids("?status=cancelled&vendor_id=V-101"), [])
        self.assertEqual(self.ids("?po_id=PO-000002"), ["PO-000002"])
        self.assertEqual(self.ids("?updated_after=" + a2["updated_at"]), ["PO-000002", "PO-000003"])
        self.assertEqual(self.ids("?updated_after=2026-01-01T00:00:00%2B00:00"), ["PO-000001", "PO-000002", "PO-000003"])
        self.assertEqual(self.ids("?updated_after=2099-01-01T00:00:00Z"), [])

    def test_record_matches_write_side_and_money_is_integer(self):
        self.seed()
        rec = self.audit("/audit/purchase-orders?po_id=PO-000002")[1]["records"][0]
        self.assertEqual(rec, self.write("GET", "/purchase-orders/PO-000002")[1]["purchase_order"])
        self.assertIs(type(rec["total_minor"]), int)
        self.assertEqual((rec["status"], rec["version"], rec["stamped_task_id"]), ("submitted", 2, "T-A"))

    def test_bad_queries_are_refused_not_ignored(self):
        self.seed()
        for q in ("?grant=G-A", "?stamped_grant_id=G-A&stamped_grant_id=G-B", "?limit=0", "?limit=abc", "?limit=100000",
                  "?cursor=garbage", "?updated_after=yesterday", "?updated_after=2026-01-01T00:00:00", "?status=open"):
            status, out = self.audit("/audit/purchase-orders" + q)
            self.assertEqual(status, 400, q)
            self.assertNotIn("records", out)
        cursor = self.audit("/audit/change-log?limit=1")[1]["next_cursor"]
        self.assertEqual(self.audit("/audit/purchase-orders?cursor=" + cursor)[0], 400)
        self.assertEqual(self.audit("/audit/change-log?vendor_id=V-100")[0], 400)
        self.assertEqual(self.audit("/audit/nothing")[0], 404)

    def test_pagination_reports_completeness_honestly(self):
        for i in range(5):
            self.create("k-%d" % i)
        status, first = self.audit("/audit/purchase-orders?limit=2")
        self.assertEqual((len(first["records"]), first["complete"]), (2, False))
        self.assertIsNotNone(first["next_cursor"])
        records, flags = self.audit_all("/audit/purchase-orders?limit=2")
        self.assertEqual(flags, [False, False, True])
        self.assertEqual([r["po_id"] for r in records], ["PO-00000%d" % i for i in range(1, 6)])
        records, flags = self.audit_all("/audit/purchase-orders?limit=5")
        self.assertEqual((len(records), flags), (5, [True]))
        records, flags = self.audit_all("/audit/purchase-orders?limit=2&stamped_grant_id=G-A&status=draft")
        self.assertEqual((len(records), flags), (5, [False, False, True]))
        records, flags = self.audit_all("/audit/change-log?limit=4")
        self.assertEqual(([r["seq"] for r in records], flags), ([1, 2, 3, 4, 5], [False, True]))
        for _ in range(3):
            self.write("POST", "/purchase-orders", token=None, body=po_body())
        records, flags = self.audit_all("/audit/denials?limit=2")
        self.assertEqual((len(records), flags), (3, [False, True]))

    def test_snapshot_version_and_as_of_advance(self):
        s0 = self.audit("/audit/purchase-orders")[1]
        self.assertEqual((s0["snapshot_version"], s0["records"], s0["complete"]), (0, [], True))
        po = self.create()
        self.write("POST", "/purchase-orders/%s/submit" % po["po_id"])
        s1 = self.audit("/audit/purchase-orders")[1]
        self.assertEqual(s1["snapshot_version"], 2)
        self.assertGreater(s1["as_of"], s0["as_of"])
        self.assertGreater(s1["as_of"], s1["records"][0]["updated_at"])
        self.assertEqual(self.audit("/audit/change-log")[1]["snapshot_version"], 2)

    def test_change_log_filters(self):
        self.seed()
        status, out = self.audit("/audit/change-log?po_id=PO-000003")
        self.assertEqual([(e["seq"], e["kind"]) for e in out["records"]], [(3, "created"), (5, "cancelled")])
        status, out = self.audit("/audit/change-log?stamped_grant_id=G-A")
        self.assertEqual([e["seq"] for e in out["records"]], [1, 2, 4])


class ChangeLogReconstructionTests(ErpTestCase):
    def test_change_log_reconstructs_every_state_of_every_order(self):
        observed = {}

        def note(out):
            po = out["purchase_order"]
            observed.setdefault(po["po_id"], []).append(po)

        script = [("a", []), ("b", ["submit"]), ("c", ["cancel"]), ("d", ["submit", "cancel"])]
        for key, verbs in script:
            status, out = self.write("POST", "/purchase-orders", body=po_body(key))
            note(out)
            for verb in verbs:
                status, out = self.write("POST", "/purchase-orders/%s/%s" % (out["purchase_order"]["po_id"], verb))
                self.assertEqual(status, 200)
                note(out)
        self.write("POST", "/purchase-orders/PO-000003/submit")  # refused transition: must leave no log entry

        log, flags = self.audit_all("/audit/change-log?limit=3")
        self.assertEqual([e["seq"] for e in log], list(range(1, len(log) + 1)))
        self.assertEqual(len(log), sum(len(v) for v in observed.values()))
        replayed, state = {}, {}
        for e in log:
            self.assertEqual(e["before"], state.get(e["po_id"]))  # each entry starts where the last one ended
            self.assertEqual(e["kind"], "created" if e["before"] is None else e["after"]["status"])
            self.assertEqual(e["at"], e["after"]["updated_at"])
            state[e["po_id"]] = e["after"]
            replayed.setdefault(e["po_id"], []).append(e["after"])
        self.assertEqual(replayed, observed)
        current = {r["po_id"]: r for r in self.audit_all("/audit/purchase-orders")[0]}
        self.assertEqual(state, current)
        self.assertEqual([len(v) for v in replayed.values()], [1, 2, 2, 3])


if __name__ == "__main__":
    unittest.main()
