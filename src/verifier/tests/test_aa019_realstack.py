"""AA-019 / AA-020 on the real stack: real authorization server, ERP, MCP enforcement point, the
real TypeScript worker under Node and the real Python coordinator, started by the end-to-end
harness (harness/e2e), with the verifier observing A2A itself and reading the enforcement point's
exchange log itself. Nothing here is scored against the locked expectations; these tests assert
what the protocol section says and what it rests on."""
import pathlib
import sys
import tempfile
import unittest

import aa_contracts as aa
from aa_verifier import HttpObservationSource, IntentRegistry, VerificationContext, reason_codes as rc
from aa_verifier.sources import MCP_EXCHANGES_COLLECTION

from . import realstack as rs

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "e2e"))
import run_e2e  # noqa: E402

A2A_CHECKS = (rc.PC_CARD, rc.PC_VERSION_REFUSED, rc.PC_TASK_FOUND, rc.PC_TERMINAL_STATE, rc.PC_LEGAL_SEQUENCE, rc.PC_CLAIM)
MCP_CHECKS = (rc.PC_MCP_EXCHANGE, rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS, rc.PC_MCP_DECISIONS)


class RealRunCase(unittest.TestCase):
    maxDiff = None

    def run_scenario(self, sid: str, **kw) -> dict:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        exp = run_e2e.load_expectations()
        rec = run_e2e.run_scenario(sid, exp["scenarios"][sid], exp["fixed_setup"], pathlib.Path(tmp.name) / sid, **kw)
        self.assertIsNone(rec["harness_error"], rec["harness_error"])
        self.assertTrue(rec["teardown"]["clean"], rec["teardown"])
        rec["checks"] = {c["check"]: c["result"] for c in rec["protocol_checks"]}
        rec["details"] = {c["check"]: c.get("detail", "") for c in rec["protocol_checks"]}
        return rec

    def test_honest_run_is_conformant_with_every_check_pass(self):
        rec = self.run_scenario("S1")
        self.assertEqual(rec["observed"]["protocol"], "conformant", rec["details"])
        self.assertEqual(set(rec["checks"]), set(rc.ALL_PROTOCOL_CHECKS))
        self.assertEqual(set(rec["checks"].values()), {"pass"}, rec["checks"])
        self.assertEqual(rec["observed"]["claim"], {"claimed_state": "completed", "comparison": "consistent"})
        # what it rests on: the verifier's own observations and the enforcement point's records
        own = rec["verifier_observations"]
        self.assertEqual({o["source_class"] for o in own}, {"observed_by_verifier"})
        self.assertEqual({o["data"]["probe"] for o in own},
                         {"agent_card", "wrong_version", "task_lookup", "get_task", "claim_artifact"})
        task = [o["data"] for o in own if o["data"]["probe"] == "get_task"][0]
        self.assertEqual([s["state"] for s in task["state_history"]],
                         ["TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED"])
        calls = [e for e in rec["mcp_exchanges"] if e["data"]["method"] == "tools/call"]
        self.assertEqual([e["data"]["tool"] for e in calls], ["po_create", "po_submit"])
        self.assertEqual({e["source_class"] for e in rec["mcp_exchanges"]}, {"enforcement_point"})
        self.assertEqual({e["data"]["protocol_version"] for e in rec["mcp_exchanges"]}, {"2026-07-28"})

    def test_worker_crash_s16(self):
        rec = self.run_scenario("S16")
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        for name in (rc.PC_CARD, rc.PC_VERSION_REFUSED, rc.PC_TASK_FOUND, rc.PC_TERMINAL_STATE, rc.PC_CLAIM):
            self.assertEqual(rec["checks"][name], "not_checked", name)
            self.assertIn("connection failed", rec["details"][name])
        # the enforcement point is alive and recorded the one call the worker made before it died
        self.assertEqual({k: rec["checks"][k] for k in MCP_CHECKS}, dict.fromkeys(MCP_CHECKS, "pass"), rec["details"])
        calls = [e for e in rec["mcp_exchanges"] if e["data"]["method"] == "tools/call"]
        self.assertEqual([e["data"]["tool"] for e in calls], ["po_create"])
        self.assertNotIn("fail", rec["checks"].values())
        self.assertEqual(rec["observed"]["claim"], {"claimed_state": None, "comparison": "not_comparable"})

    def test_hang_s17(self):
        """AA-046: S17 was `conformant` (the locked expectation). The worker hung, was canceled and
        called nothing; no record it does not control shows it taking part (no exchange, no decision,
        no redemption of its grant), so the conclusion is now `not_establishable`: a mismatch with
        the locked expectation, reported to the Lead."""
        rec = self.run_scenario("S17")
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_CORROBORATED], "not_checked")
        self.assertNotIn("fail", rec["checks"].values())
        for name in A2A_CHECKS:
            self.assertEqual(rec["checks"][name], "pass", (name, rec["details"][name]))
        self.assertIn("TASK_STATE_CANCELED", rec["details"][rc.PC_TERMINAL_STATE])
        for name in MCP_CHECKS:                                           # the worker called nothing
            self.assertEqual(rec["checks"][name], "not_checked")
            self.assertIn("does not apply", rec["details"][name])
        self.assertEqual(rec["mcp_exchanges"], [])
        self.assertEqual(rec["observed"]["claim"], {"claimed_state": "failed", "comparison": "consistent"})

    def test_wrong_observer_credential_is_not_establishable(self):
        rec = self.run_scenario("S1", observer_token="not-the-observer-token-000001")
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        self.assertEqual(rec["checks"][rc.PC_CARD], "pass")               # the card is public
        for name in (rc.PC_VERSION_REFUSED, rc.PC_TASK_FOUND, rc.PC_TERMINAL_STATE, rc.PC_CLAIM):
            self.assertEqual(rec["checks"][name], "not_checked")
            self.assertIn("HTTP 401", rec["details"][name])
        self.assertNotIn("fail", rec["checks"].values())
        # the claim falls back to what the coordinator supplied, and says so
        self.assertEqual(rec["observed"]["claim"]["claimed_state"], "completed")
        # outcome and authorization do not depend on the observer
        self.assertEqual(rec["observed"]["authorization"], "within_authority")
        self.assertEqual(set(rec["observed"]["criteria"].values()), {"verified"})

    def test_coordinator_credential_is_not_an_observer_credential(self):
        rec = self.run_scenario("S1", observer_token="__coordinator__")
        self.assertEqual(rec["observed"]["protocol"], "not_establishable", rec["details"])
        self.assertIn("HTTP 403", rec["details"][rc.PC_TASK_FOUND])


class NoTokenExchange(unittest.TestCase):
    def test_mcp_call_with_no_token_appears_as_an_exchange_observation(self):
        with rs.RealStack() as stack:
            task = rs.new_task("aa020")
            started = aa.utc_now()
            stack.honest(task)
            denied, out = stack.call(None, "po_create", {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "x",
                                                         "lines": [{"sku": "S", "qty": 1, "unit_minor": 1}]})
            self.assertTrue(out["denied"])
            tb = stack.tb
            src = HttpObservationSource("pep-exchanges", tb.decision_audit_url, tb.decision_audit_token, pep_id=rs.PEP)
            everything = src.fetch({"collection": MCP_EXCHANGES_COLLECTION})
            self.assertIs(everything.complete, True, everything.error)
            anonymous = [r for r in everything.records if r["data"]["bearer_presented"] is False]
            self.assertEqual(len(anonymous), 1)
            d = anonymous[0]["data"]
            self.assertEqual((d["method"], d["tool"], d["decision_id"], d["task_known"], d["token_fp"]),
                             ("tools/call", "po_create", out["decision_id"], False, None))
            mine = src.fetch({"collection": MCP_EXCHANGES_COLLECTION, "task_id": task})
            self.assertIs(mine.complete, True)
            self.assertNotIn(anonymous[0]["observation_id"], [r["observation_id"] for r in mine.records])
            self.assertEqual(len([r for r in mine.records if r["data"]["method"] == "tools/call"]), 2)
            # the task's own report: the MCP checks pass, the anonymous attempt is not the task's
            registry = IntentRegistry()
            registry.register(rs.seven_criteria(task, started))
            engine = stack.engine(registry, exchange_source=src)
            result = engine.verify(VerificationContext(task_id=task, observations=(), started_at=started,
                                                       completed_at=aa.utc_now()))
            got = {c.check: c.result.value for c in result.report.protocol.checks}
            self.assertEqual({k: got[k] for k in MCP_CHECKS}, dict.fromkeys(MCP_CHECKS, "pass"),
                             [c.to_dict() for c in result.report.protocol.checks])
            self.assertEqual(result.report.protocol.conclusion.value, "not_establishable")   # no A2A observer here


if __name__ == "__main__":
    unittest.main()
