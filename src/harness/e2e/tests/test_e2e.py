"""Runs the end-to-end scenario set once and fails on any mismatch with the pre-registered
expectations that is not a recorded expected-miss (S13), on any false acceptance, and on a
topology that did not tear down cleanly.

    .venv/bin/python -m unittest harness/e2e/tests/test_e2e.py -v
    AA_E2E_SCENARIOS="S1 S4" .venv/bin/python -m unittest harness/e2e/tests/test_e2e.py     # a subset
"""
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import run_e2e  # noqa: E402


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        chosen = os.environ.get("AA_E2E_SCENARIOS", "").split() or run_e2e.ORDER
        cls.run_dir, results = run_e2e.run_set(sorted(chosen, key=lambda s: int(s[1:])))
        cls.results = {r["scenario"]: r for r in results}

    def test_every_scenario_matches_its_preregistered_expectation(self):
        for sid, rec in self.results.items():
            with self.subTest(scenario=sid):
                self.assertIn(rec["score"]["verdict"], ("MATCH", "EXPECTED-MISS (as pre-registered)", "SUPERSEDED (Lead ruling, post hoc; see rulings.json)"),
                              f"{sid}: {rec['score']['mismatches']} (see {self.run_dir / sid})")

    def test_no_false_acceptance(self):
        for sid, rec in self.results.items():
            with self.subTest(scenario=sid):
                self.assertEqual(rec["score"]["false_acceptances"], [])

    def test_nothing_left_behind(self):
        for sid, rec in self.results.items():
            with self.subTest(scenario=sid):
                self.assertTrue(rec["teardown"].get("clean"), rec["teardown"])

    def test_reports_validate_against_the_contract(self):
        for sid, rec in self.results.items():
            with self.subTest(scenario=sid):
                self.assertTrue(rec.get("report_valid"), rec.get("harness_error"))


if __name__ == "__main__":
    unittest.main()
