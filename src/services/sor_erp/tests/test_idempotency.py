import threading
import unittest

from .helpers import PO_TOTAL, WRITER_A, WRITER_B, ErpTestCase, call, po_body


class IdempotencyTests(ErpTestCase):
    def test_duplicate_key_returns_the_original_order(self):
        s1, o1 = self.write("POST", "/purchase-orders", body=po_body("same"))
        s2, o2 = self.write("POST", "/purchase-orders", body=po_body("same"))
        self.assertEqual((s1, o1["idempotent_replay"]), (201, False))
        self.assertEqual((s2, o2["idempotent_replay"]), (200, True))
        self.assertEqual(o1["purchase_order"], o2["purchase_order"])
        self.assertEqual(self.count_orders(), 1)
        self.assertEqual(len(self.audit_all("/audit/change-log")[0]), 1)

    def test_replay_returns_current_state_after_a_transition(self):
        po = self.create("same")
        self.write("POST", "/purchase-orders/%s/submit" % po["po_id"])
        status, out = self.write("POST", "/purchase-orders", body=po_body("same"))
        self.assertEqual((status, out["purchase_order"]["po_id"], out["purchase_order"]["status"]), (200, po["po_id"], "submitted"))
        self.assertEqual(self.count_orders(), 1)

    def test_key_is_scoped_to_the_grant(self):
        a = self.create("same", WRITER_A)
        b = self.create("same", WRITER_B)
        self.assertNotEqual(a["po_id"], b["po_id"])
        self.assertEqual((a["stamped_grant_id"], b["stamped_grant_id"]), ("G-A", "G-B"))
        self.assertEqual(self.count_orders(), 2)

    def test_same_key_with_a_different_request_is_a_conflict(self):
        self.create("same")
        for change in ({"vendor": "V-101"}, {"currency": "EUR"}, {"lines": [{"sku": "W", "qty": 1, "unit_price_minor": 1}]}):
            status, out = self.write("POST", "/purchase-orders", body=po_body("same", **change))
            self.assertEqual((status, out["error"]), (409, "idempotency_key_reuse"), change)
        self.assertEqual(self.count_orders(), 1)

    def _race(self, n, body_for, token_for=lambda i: WRITER_A):
        barrier = threading.Barrier(n)
        results = [None] * n

        def worker(i):
            barrier.wait()
            results[i] = call(self.srv.write_port, "POST", "/purchase-orders", token_for(i), body_for(i))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertNotIn(None, results)
        return results

    def test_concurrent_requests_with_one_key_create_one_order(self):
        for round_no in range(3):
            key = "race-%d" % round_no
            results = self._race(24, lambda i: po_body(key))
            statuses = sorted(s for s, _ in results)
            self.assertEqual(statuses, [200] * 23 + [201], statuses)
            self.assertEqual(len({o["purchase_order"]["po_id"] for _, o in results}), 1)
            self.assertEqual(sum(1 for _, o in results if not o["idempotent_replay"]), 1)
            self.assertEqual(self.count_orders(), round_no + 1)
            log = self.audit_all("/audit/change-log")[0]
            self.assertEqual(len(log), round_no + 1)

    def test_concurrent_same_key_under_two_grants_creates_exactly_two(self):
        results = self._race(20, lambda i: po_body("shared"), lambda i: WRITER_A if i % 2 else WRITER_B)
        self.assertEqual(sorted(s for s, _ in results), [200] * 18 + [201] * 2)
        by_grant = {}
        for _, o in results:
            by_grant.setdefault(o["purchase_order"]["stamped_grant_id"], set()).add(o["purchase_order"]["po_id"])
        self.assertEqual({g: len(ids) for g, ids in by_grant.items()}, {"G-A": 1, "G-B": 1})
        self.assertEqual(self.count_orders(), 2)

    def test_concurrent_distinct_keys_all_succeed_with_unique_ids(self):
        results = self._race(20, lambda i: po_body("k-%d" % i))
        self.assertEqual([s for s, _ in results], [201] * 20)
        ids = sorted(o["purchase_order"]["po_id"] for _, o in results)
        self.assertEqual(ids, ["PO-%06d" % i for i in range(1, 21)])
        log = self.audit_all("/audit/change-log")[0]
        self.assertEqual([e["seq"] for e in log], list(range(1, 21)))
        self.assertEqual(sum(r["total_minor"] for r in self.audit_all("/audit/purchase-orders")[0]), 20 * PO_TOTAL)


if __name__ == "__main__":
    unittest.main()
