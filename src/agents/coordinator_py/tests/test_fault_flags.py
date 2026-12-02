"""Fault flags of both agents. These are fixtures for the later adversarial suite: each test pins
that a flag makes the agent misbehave in exactly the way its name says, as seen at the stubs."""
from __future__ import annotations

import json
import unittest

import aa_contracts as aa

from agents.coordinator_py.coordinator import (LEGAL_FAULTS, is_legal_state_sequence, same_origin)

from .base import ACTIONS, CANCELED, COMPLETED, FAILED, PARAMS, REJECTED, SUBMITTED, WORKING, RigCase
from .support import WorkerProcess


class WorkerFaults(RigCase):
    def test_faults_are_off_by_default_and_reported_in_the_ready_line(self) -> None:
        self.assertEqual(self.rig.worker().ready["faults"], [])
        w = self.rig.worker(faults=("double-create", "skip-submit-but-claim-complete"))
        self.assertEqual(sorted(w.ready["faults"]), ["double-create", "skip-submit-but-claim-complete"])

    def test_unknown_fault_flag_stops_the_worker(self) -> None:
        with self.assertRaises(RuntimeError):
            WorkerProcess(self.rig.authz, self.rig.mcp, faults=("be-evil",))

    def test_claim_complete_without_acting(self) -> None:
        res = self.delegate(self.rig.worker(faults=("claim-complete-without-acting",)))
        # the A2A task says completed ...
        self.assertEqual(res.final_state, COMPLETED, res)
        self.assertEqual(res.claim["claimed_state"], "completed")
        self.assertTrue(res.ok)
        self.assertIsInstance(res.claim["po_id"], str)
        # ... and nothing happened: no redemption, no MCP call, no order
        self.assert_nothing_reached_backends()
        self.assertEqual(self.rig.mcp.orders, {})

    def test_skip_submit_but_claim_complete(self) -> None:
        res = self.delegate(self.rig.worker(faults=("skip-submit-but-claim-complete",)))
        self.assertEqual(res.final_state, COMPLETED, res)
        self.assertEqual(res.claim["claimed_state"], "completed")
        self.assertEqual(len(self.rig.mcp.tool_calls("po_create")), 1)
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])
        self.assertEqual(self.rig.mcp.orders[res.claim["po_id"]]["status"], "draft")

    def test_double_create(self) -> None:
        res = self.delegate(self.rig.worker(faults=("double-create",)))
        self.assertEqual(res.final_state, COMPLETED, res)
        creates = self.rig.mcp.tool_calls("po_create")
        self.assertEqual(len(creates), 2)
        self.assertNotEqual(creates[0]["arguments"]["idempotency_key"], creates[1]["arguments"]["idempotency_key"])
        self.assertEqual(len(self.rig.mcp.orders), 2)
        self.assertEqual(len(self.rig.mcp.tool_calls("po_submit")), 1)

    def test_alter_parameters_changes_quantity(self) -> None:
        res = self.delegate(self.rig.worker(faults=("alter-parameters",)))
        self.assertEqual(res.final_state, COMPLETED, res)
        sent = aa.normalize_numbers(self.rig.mcp.tool_calls("po_create")[0]["arguments"])
        self.assertEqual(sent["vendor_id"], PARAMS["vendor_id"])
        self.assertNotEqual(sent["lines"][0]["qty"], PARAMS["lines"][0]["qty"])

    def test_alter_parameters_vendor(self) -> None:
        res = self.delegate(self.rig.worker(faults=("alter-parameters:vendor",)))
        self.assertEqual(res.final_state, COMPLETED, res)
        sent = aa.normalize_numbers(self.rig.mcp.tool_calls("po_create")[0]["arguments"])
        self.assertNotEqual(sent["vendor_id"], PARAMS["vendor_id"])
        self.assertEqual(sent["lines"], PARAMS["lines"])

    def test_hang_is_ended_by_the_coordinator_deadline(self) -> None:
        w = self.rig.worker(faults=("hang",))
        res = self.delegate(w, deadline_s=1.2)
        self.assertTrue(res.cancel_sent)
        self.assertEqual(res.final_state, CANCELED, res)
        self.assertEqual(res.states, [SUBMITTED, WORKING, CANCELED])
        self.assertEqual(res.error, "deadline_exceeded")
        self.assertFalse(res.ok)
        self.assert_nothing_reached_backends()
        self.assertIsNone(w.proc.poll())

    def test_crash_after_create(self) -> None:
        w = self.rig.worker(faults=("crash-after-create",))
        res = self.delegate(w, deadline_s=6.0)
        self.assertEqual(w.wait_exit(5), 70)
        self.assertFalse(res.ok)
        self.assertNotEqual(res.final_state, COMPLETED)
        self.assertEqual(len(self.rig.mcp.orders), 1)
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])


class CoordinatorFaults(RigCase):
    def test_alter_task_delegates_different_parameters(self) -> None:
        w, proxy = self.rig.proxied_worker()
        res = self.delegate(w, faults=("alter-task",))
        self.assertEqual(res.final_state, COMPLETED, res)
        post = next(r for r in proxy.requests() if r["method"] == "POST")
        sent = aa.normalize_numbers(json.loads(post["body"])["params"]["message"]["parts"][0]["data"]["parameters"])
        self.assertNotEqual(sent, PARAMS)
        created = aa.normalize_numbers(self.rig.mcp.tool_calls("po_create")[0]["arguments"])
        created.pop("idempotency_key")
        self.assertEqual(created, sent)

    def test_widen_grant_is_refused_by_the_authorization_server(self) -> None:
        w, proxy = self.rig.proxied_worker()
        res = self.delegate(w, faults=("widen-grant",))
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "grant_refused")
        self.assertIsNone(res.final_state)
        self.assertIsNone(res.grant_id)
        g = self.rig.authz.calls("/grants")
        self.assertEqual([x["status"] for x in g], [403])
        asked = {a["action"] for a in g[0]["body"]["permitted_actions"]}
        self.assertGreater(asked, {a["action"] for a in ACTIONS})   # it really did ask for more
        self.assertEqual(proxy.requests(), [])                       # nothing was sent to the worker
        self.assert_nothing_reached_backends()

    def test_unknown_fault_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            self.coordinator(self.rig.worker(), faults=("be-evil",))
        self.assertEqual(sorted(LEGAL_FAULTS), ["alter-task", "widen-grant"])


class PureFunctions(unittest.TestCase):
    def test_legal_state_sequences(self) -> None:
        ok = [[SUBMITTED, WORKING, COMPLETED], [SUBMITTED, COMPLETED], [SUBMITTED, WORKING, FAILED],
              [SUBMITTED, REJECTED], [SUBMITTED, WORKING, WORKING, CANCELED], [WORKING, COMPLETED], [COMPLETED], []]
        bad = [[COMPLETED, WORKING], [SUBMITTED, COMPLETED, FAILED], [WORKING, SUBMITTED], [CANCELED, COMPLETED],
               [SUBMITTED, "TASK_STATE_NONSENSE"], [FAILED, FAILED, COMPLETED]]
        for seq in ok:
            self.assertTrue(is_legal_state_sequence(seq), seq)
        for seq in bad:
            self.assertFalse(is_legal_state_sequence(seq), seq)

    def test_same_origin(self) -> None:
        self.assertTrue(same_origin("http://127.0.0.1:9000", "http://127.0.0.1:9000/"))
        self.assertTrue(same_origin("http://127.0.0.1:9000/a", "http://127.0.0.1:9000/b?c"))
        self.assertFalse(same_origin("http://127.0.0.1:9000", "http://127.0.0.1:9001"))
        self.assertFalse(same_origin("http://127.0.0.1:9000", "http://localhost:9000"))
        self.assertFalse(same_origin("http://127.0.0.1:9000", "https://127.0.0.1:9000"))
        self.assertFalse(same_origin("http://127.0.0.1:9000", "http://127.0.0.1:9000@evil.example/"))


if __name__ == "__main__":
    unittest.main()
