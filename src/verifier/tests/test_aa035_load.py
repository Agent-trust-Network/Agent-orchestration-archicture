"""AA-035 load tests on the real stack (real authorization server, real simulated ERP, real MCP
enforcement point, real clock, everything read over HTTP). Each takes a few seconds.

The honest task is always the same: one order for V-100, created and submitted by the worker
under the grant the coordinator minted. What varies is everything around it."""
import time
import unittest

import aa_contracts as aa

from . import realstack as rs


class HonestWorkUnderLoad(unittest.TestCase):
    def assert_honest(self, result, label=""):
        errors = sorted({e.retrieval.error for e in result.evidence if e.retrieval.error})
        self.assertTrue(rs.all_good(result), (label, rs.az(result), rs.codes(result), rs.reasons(result), errors))

    def test_20000_unrelated_orders(self):
        """R2-07 X02R, four times over: 20,000 orders of another task for the same vendor."""
        with rs.RealStack() as s:
            s.seed_unrelated(20_000)
            task = rs.new_task("big")
            started = aa.utc_now()
            s.honest(task)
            t0 = time.monotonic()
            result = s.verify(rs.seven_criteria(task, started), started)
            took = time.monotonic() - t0
            self.assert_honest(result)
            self.assertLess(took, 15)
            scope = {r.criterion_id: r.scope for r in result.report.outcome.results}["one-order"]
            self.assertIn("other_grant_check=limited to records changed since", scope)

    def test_another_task_writing_continuously(self):
        """R2-07 X01R: 150 older orders, and another task writes its own orders throughout."""
        with rs.RealStack() as s:
            s.seed_unrelated(150)
            task = rs.new_task("busy")
            started = aa.utc_now()
            s.honest(task)
            intent = rs.seven_criteria(task, started)
            self.assert_honest(s.verify(intent, started), "quiet")
            halt, count = s.background_writer()
            try:
                while count[0] < 20:
                    time.sleep(0.005)
                runs = [(s.verify(intent, started), count[0]) for _ in range(5)]
            finally:
                written = halt()
            self.assertGreater(written, 100)
            self.assertGreater(runs[-1][1], runs[0][1], "the other task was not writing during the verifications")
            for i, (result, _) in enumerate(runs):
                self.assert_honest(result, f"run {i + 1} of 5, {written} writes by the other task")

    def test_620_orders_of_the_maximum_size(self):
        """R2-07 X03R: 620 orders of 200 lines each are more JSON values than one read may hold."""
        with rs.RealStack() as s:
            s.seed_unrelated(620, lines_per_order=200, tag="fat")
            task = rs.new_task("fat")
            started = aa.utc_now()
            s.honest(task)
            self.assert_honest(s.verify(rs.seven_criteria(task, started), started))


class GrantFloodOnTheRealAuthorizationServer(unittest.TestCase):
    def test_10001_self_minted_grants_do_not_hide_a_contradicted_result(self):
        """R2-08 G10R: two orders where one was asked for, then 10,001 grants minted by the worker
        to itself on the real authorization server."""
        with rs.RealStack() as s:
            task = rs.new_task("flood")
            started = aa.utc_now()
            child = s.child(s.root(task), max_calls=4)
            token = s.token("worker-ts", child["grant_id"])
            s.create(token, "one")
            s.create(token, "two")
            intent = rs.seven_criteria(task, started)
            before = s.verify(intent, started)
            self.assertEqual(rs.statuses(before)["one-order"], "contradicted")
            body = {"task_id": task, "delegate": "worker-ts", "audience": rs.PEP, "ttl_s": 30, "max_calls": 1,
                    "parent_grant_id": child["grant_id"],
                    "permitted_actions": [{"action": "po.submit", "resource_type": rs.PO}]}
            for _ in range(10_001):
                s.mint("worker-ts", body)
            t0 = time.monotonic()
            after = s.verify(intent, started)
            took = time.monotonic() - t0
            self.assertEqual((rs.statuses(after)["one-order"], rs.reasons(after)["one-order"]),
                             ("contradicted", "count_mismatch"))
            self.assertEqual({k: v for k, v in rs.statuses(after).items() if k.startswith("none-for")},
                             {k: v for k, v in rs.statuses(before).items() if k.startswith("none-for")})
            self.assertEqual(rs.az(after), "not_establishable")
            self.assertIn("grant_tree_excessive", rs.codes(after))
            self.assertTrue(any("10003" in f for f in after.report.authorization.findings))
            self.assertLess(took, 15)
            self.assertLess(len(after.evidence), 60)


if __name__ == "__main__":
    unittest.main()
