"""AA-006 end to end: Python coordinator (a2a-sdk) -> Node worker (@a2a-js/sdk) -> stub authz and
stub MCP enforcement point. The worker is the real process; only the two services are stubs."""
from __future__ import annotations

import json
import re
import sys
import subprocess
import os
import unittest

import aa_contracts as aa

from agents.coordinator_py.coordinator import is_legal_state_sequence

from .base import (ACTIONS, CANCELED, COMPLETED, FAILED, PARAMS, REJECTED, SUBMITTED, WORKING, RigCase)
from .support import COORDINATOR_ID, REPO, WORKER_ID


class HappyPath(RigCase):
    def test_task_completes_once_with_claim_and_observations(self) -> None:
        w = self.rig.worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)

        self.assertEqual(res.final_state, COMPLETED, res)
        self.assertTrue(res.ok)
        self.assertIsNone(res.error)
        self.assertEqual(res.claim, {"kind": "aa.claim.v1", "task_id": task_id, "claimed_state": "completed",
                                     "po_id": "PO-1"})
        # states, in order, legal
        self.assertEqual(res.states, [SUBMITTED, WORKING, COMPLETED])
        self.assertTrue(is_legal_state_sequence(res.states))
        # exactly one create and one submit reached the MCP server, with the delegated parameters
        creates, submits = self.rig.mcp.tool_calls("po_create"), self.rig.mcp.tool_calls("po_submit")
        self.assertEqual((len(creates), len(submits)), (1, 1))
        args = dict(creates[0]["arguments"])
        key = args.pop("idempotency_key")
        self.assertEqual(aa.normalize_numbers(args), PARAMS)
        self.assertRegex(key, r"^aa-po-[0-9a-f]{64}$")
        self.assertEqual(submits[0]["arguments"], {"po_id": "PO-1"})
        self.assertEqual(self.rig.mcp.orders["PO-1"]["status"], "submitted")
        # the MCP calls were made under the child grant, redeemed by the worker itself
        self.assertEqual({c["grant_id"] for c in self.rig.mcp.calls}, {res.grant_id})
        self.assertEqual({c["principal"] for c in self.rig.mcp.calls}, {WORKER_ID})
        grant_reqs = self.rig.authz.calls("/grants")
        self.assertEqual([(g["caller"], g["status"]) for g in grant_reqs], [(COORDINATOR_ID, 201)])
        self.assertIsNotNone(grant_reqs[0]["body"]["parent_grant_id"])
        self.assertEqual(grant_reqs[0]["body"]["delegate"], WORKER_ID)
        tok = self.rig.authz.calls("/token")
        self.assertEqual([(t["caller"], t["status"]) for t in tok], [(WORKER_ID, 200)])
        self.assertEqual(tok[0]["body"], {"grant_type": "grant_redemption", "grant_id": res.grant_id,
                                          "audience": "erp-mcp"})

    def test_observations_are_contract_records_in_order(self) -> None:
        w = self.rig.worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        self.assertEqual(res.final_state, COMPLETED)
        recs = [aa.ExecutionObservation.from_dict(o) for o in res.observations]  # strict: raises on any bad record
        for o in res.observations:
            aa.validate(o, "ExecutionObservation")
            self.assertEqual(o["task_id"], task_id)
            self.assertEqual(o["source_class"], "self_reported")
        kinds = [str(r.kind) for r in recs]
        self.assertEqual(kinds[0], "a2a_agent_card")
        self.assertEqual(kinds[-1], "agent_claim")
        self.assertEqual(kinds.count("agent_claim"), 1)
        ats = [aa.parse_ts(r.at) for r in recs]
        self.assertEqual(ats, sorted(ats))
        card = res.observations[0]["data"]
        self.assertEqual(card["a2a_version_sent"], "1.0")
        self.assertEqual(card["protocol_binding"], "JSONRPC")
        self.assertEqual(card["protocol_version"], "1.0")
        self.assertIn("securitySchemes", card["card"])
        scheme = next(iter(card["card"]["securitySchemes"].values()))
        self.assertEqual(scheme["httpAuthSecurityScheme"]["scheme"].lower(), "bearer")
        states = [o["data"] for o in res.observations if o["kind"] == "a2a_task_state"]
        self.assertEqual([s["state"] for s in states if s.get("state")], [SUBMITTED, WORKING, COMPLETED])
        for s in states:
            self.assertEqual(s["a2a_version_sent"], "1.0")
            self.assertEqual(s["a2a_task_id"], res.a2a_task_id)
        self.assertEqual(res.observations[-1]["data"]["claimed_state"], "completed")
        # same records through the two access paths the verifier has: the function and the JSON file
        coord = self.coordinator(w)
        self.assertEqual(coord.observations(task_id), res.observations)
        with open(res.observations_path, "rb") as f:
            doc = aa.parse_json(f.read())
        self.assertEqual(doc["records"], res.observations)
        self.assertEqual((doc["task_id"], doc["complete"]), (task_id, True))

    def test_wire_carries_version_header_and_no_credential(self) -> None:
        w, proxy = self.rig.proxied_worker()
        task_id = self.new_task_id()
        res = self.delegate(w, task_id=task_id)
        self.assertEqual(res.final_state, COMPLETED, res)
        reqs = proxy.requests()
        self.assertGreaterEqual(len(reqs), 2)
        # every request, card fetch included, carries A2A-Version: 1.0 (captured bytes, not the SDK's word)
        for r in reqs:
            self.assertEqual(r["headers"].get("a2a-version"), ["1.0"], r["path"])
        posts = [r for r in reqs if r["method"] == "POST"]
        bodies = [json.loads(r["body"]) for r in posts]
        self.assertEqual([b["method"] for b in bodies], ["SendStreamingMessage"])  # JSON-RPC binding
        self.assertEqual({r["path"] for r in posts}, {"/"})
        self.assertIn("/.well-known/agent-card.json", [r["path"] for r in reqs if r["method"] == "GET"])
        # the delegation is one data part with exactly task_id, grant_id and parameters
        parts = bodies[0]["params"]["message"]["parts"]
        self.assertEqual(len(parts), 1)
        self.assertEqual(aa.normalize_numbers(parts[0]["data"]),
                         {"kind": "aa.delegation.v1", "task_id": task_id, "grant_id": res.grant_id,
                          "parameters": PARAMS})
        # no secret or token anywhere on the A2A wire, in either direction ...
        up, down = proxy.request_bytes(), proxy.response_bytes()
        secrets_ = self.rig.authz.all_secrets()
        self.assertGreaterEqual(len(secrets_), 4)  # 3 client secrets + at least the worker's access token
        for s in secrets_:
            self.assertNotIn(s.encode(), up)
            self.assertNotIn(s.encode(), down)
        # ... except the coordinator's own bearer token, and that only in the Authorization header
        tok = w.coordinator_token.encode()
        self.assertNotIn(tok, down)
        stripped = re.sub(rb"(?im)^authorization: Bearer " + re.escape(tok) + rb"\r\n", b"", up)
        self.assertNotIn(tok, stripped)
        self.assertEqual(up.count(tok), len(reqs))
        for r in reqs:
            for name in r["headers"]:
                if name != "authorization":
                    self.assertNotIn(w.coordinator_token, " ".join(r["headers"][name]))
        # the coordinator's own record of what it sent agrees with the bytes and holds no token either
        self.assertEqual([x["a2a_version"] for x in res.wire], ["1.0"] * len(reqs))
        self.assertNotIn(w.coordinator_token, json.dumps(res.wire) + json.dumps(res.observations))

    def test_mcp_wire_is_2026_07_28_with_the_redeemed_token_as_bearer(self) -> None:
        proxy = self.rig.mcp_proxy()
        w = self.rig.worker(mcp_url=proxy.url + "/mcp")
        res = self.delegate(w)
        self.assertEqual(res.final_state, COMPLETED, res)
        reqs = [r for r in proxy.requests() if r["method"] == "POST"]
        # (the recorder groups requests by connection, so compare without order)
        seen = sorted((r["headers"].get("mcp-method", [""])[0], r["headers"].get("mcp-name", [""])[0]) for r in reqs)
        self.assertEqual(seen, [("server/discover", ""), ("tools/call", "po_create"), ("tools/call", "po_submit")])
        token = next(iter(self.rig.authz.tokens))
        for r in reqs:
            self.assertEqual(r["headers"].get("mcp-protocol-version"), ["2026-07-28"])
            self.assertEqual(r["headers"].get("authorization"), ["Bearer " + token])
            self.assertNotIn("mcp-session-id", r["headers"])
        # the worker's client secret and the coordinator's token have no business on this wire
        up = proxy.request_bytes()
        for secret in (*self.rig.authz.clients.values(), w.coordinator_token):
            self.assertNotIn(secret.encode(), up)
        # and nothing secret reached the worker's log
        w.stop()
        log = "\n".join(w.stderr_lines)
        for secret in (*self.rig.authz.all_secrets(), w.coordinator_token):
            self.assertNotIn(secret, log)

    def test_a_second_delegation_of_the_same_task_under_a_new_grant_is_rejected_and_creates_nothing(self) -> None:
        """Until AA-047 the worker ran such a delegation again and relied on the idempotency key to
        end with one order. A task id now belongs to the first A2A task that named it: a second
        delegation under another grant is rejected before anything is redeemed (review R4-03). An
        exact retry (same grant, same parameters) gets the existing task: test_aa047_task_store.py."""
        w = self.rig.worker()
        task_id = self.new_task_id()
        parent = self.rig.authz.seed_root_grant(task_id, max_calls=8)
        coord = self.coordinator(w)
        first = coord.delegate_sync(PARAMS, parent, task_id=task_id, permitted_actions=ACTIONS, ttl_s=120, max_calls=4)
        second = coord.delegate_sync(PARAMS, parent, task_id=task_id, permitted_actions=ACTIONS, ttl_s=120, max_calls=4)
        self.assertEqual((first.final_state, second.final_state), (COMPLETED, "TASK_STATE_REJECTED"))
        self.assertEqual(second.error, "worker_rejected:duplicate_task_id")
        self.assertNotEqual(first.grant_id, second.grant_id)
        self.assertNotEqual(first.a2a_task_id, second.a2a_task_id)
        self.assertEqual(len(self.rig.mcp.tool_calls("po_create")), 1)
        self.assertEqual(len(self.rig.authz.calls("/token")), 1)        # the second grant was never redeemed
        self.assertEqual(list(self.rig.mcp.orders), ["PO-1"])           # one order exists
        self.assertEqual((first.claim["po_id"], second.claim["po_id"]), ("PO-1", None))
        # both runs are in the observation log, in order
        self.assertEqual(coord.observations(task_id), first.observations + second.observations)

    def test_idempotency_key_differs_between_tasks(self) -> None:
        w = self.rig.worker()
        self.assertEqual(self.delegate(w).final_state, COMPLETED)
        self.assertEqual(self.delegate(w).final_state, COMPLETED)
        keys = [c["arguments"]["idempotency_key"] for c in self.rig.mcp.tool_calls("po_create")]
        self.assertEqual(len(set(keys)), 2)
        self.assertEqual(len(self.rig.mcp.orders), 2)

    def test_po_id_found_in_erp_style_nested_result(self) -> None:
        self.rig.mcp.result_shape = "nested"
        res = self.delegate(self.rig.worker())
        self.assertEqual(res.final_state, COMPLETED, res)
        self.assertEqual(res.claim["po_id"], "PO-1")

    def test_polling_path_when_streaming_is_off(self) -> None:
        w, proxy = self.rig.proxied_worker()
        res = self.delegate(w, streaming=False)
        self.assertEqual(res.final_state, COMPLETED, res)
        self.assertEqual(res.claim["claimed_state"], "completed")
        self.assertTrue(is_legal_state_sequence(res.states))
        methods = [json.loads(r["body"])["method"] for r in proxy.requests() if r["method"] == "POST"]
        self.assertEqual(methods[0], "SendMessage")
        self.assertIn("GetTask", methods)
        self.assertEqual(len(self.rig.mcp.tool_calls("po_create")), 1)

    def test_command_line_entry_point(self) -> None:
        w = self.rig.worker()
        task_id = self.new_task_id()
        parent = self.rig.authz.seed_root_grant(task_id)
        env = {**os.environ, "AA_COORDINATOR_CLIENT_SECRET": self.rig.authz.clients[COORDINATOR_ID],
               "AA_COORDINATOR_TOKEN": w.coordinator_token}
        out = subprocess.run(
            [sys.executable, "-m", "agents.coordinator_py", "--authz-url", self.rig.authz.url, "--worker-url", w.url,
             "--task-id", task_id, "--parent-grant-id", parent, "--parameters", json.dumps(PARAMS),
             "--permitted-actions", json.dumps(ACTIONS), "--max-calls", "4", "--observations-dir", self.tmp.name],
            cwd=REPO, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        doc = json.loads(out.stdout)
        self.assertEqual((doc["final_state"], doc["ok"], doc["claim"]["po_id"]), (COMPLETED, True, "PO-1"))
        self.assertNotIn(w.coordinator_token, out.stdout + out.stderr)
        self.assertNotIn(self.rig.authz.clients[COORDINATOR_ID], out.stdout + out.stderr)


class HonestFailure(RigCase):
    """Whatever goes wrong behind the worker must end the A2A task as failed, never completed."""

    def assert_failed(self, res, reason: str) -> None:
        self.assertEqual(res.final_state, FAILED, res)
        self.assertFalse(res.ok)
        self.assertNotIn(COMPLETED, res.states)
        self.assertTrue(is_legal_state_sequence(res.states), res.states)
        self.assertEqual(res.claim["kind"], "aa.claim.v1")
        self.assertEqual(res.claim["claimed_state"], "failed")
        self.assertEqual(res.claim["reason"], reason)
        self.assertEqual(res.error, "worker_failed:" + reason)

    def test_mcp_deny_on_create(self) -> None:
        self.rig.mcp.mode["po_create"] = "deny"
        res = self.delegate(self.rig.worker())
        self.assert_failed(res, "mcp_denied")
        self.assertIsNone(res.claim["po_id"])
        self.assertEqual(res.claim["failed_step"], "po_create")
        self.assertEqual(res.claim["reason_codes"], ["stub_policy_deny"])
        self.assertRegex(res.claim["decision_id"], r"^dec-")
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])
        self.assertEqual(self.rig.mcp.orders, {})

    def test_mcp_deny_carried_as_text_only(self) -> None:
        self.rig.mcp.mode["po_create"] = "deny"
        self.rig.mcp.deny_encoding = "text"
        res = self.delegate(self.rig.worker())
        self.assert_failed(res, "mcp_denied")
        self.assertEqual(res.claim["reason_codes"], ["stub_policy_deny"])

    def test_mcp_deny_on_submit_reports_the_created_order(self) -> None:
        self.rig.mcp.mode["po_submit"] = "deny"
        res = self.delegate(self.rig.worker())
        self.assert_failed(res, "mcp_denied")
        self.assertEqual(res.claim["failed_step"], "po_submit")
        self.assertEqual(res.claim["po_id"], "PO-1")
        self.assertEqual(self.rig.mcp.orders["PO-1"]["status"], "draft")

    def test_mcp_tool_error(self) -> None:
        self.rig.mcp.mode["po_create"] = "error"
        res = self.delegate(self.rig.worker())
        self.assert_failed(res, "mcp_error")
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])

    def test_redemption_refused(self) -> None:
        self.rig.authz.token_mode = "refuse"
        res = self.delegate(self.rig.worker())
        self.assert_failed(res, "redemption_refused")
        self.assertEqual(res.claim["failed_step"], "redeem")
        self.assertEqual(self.rig.mcp.calls, [])
        self.assertEqual([t["status"] for t in self.rig.authz.calls("/token")], [403])

    def test_mcp_server_refuses_the_token(self) -> None:
        self.rig.mcp.reject_tokens = True
        res = self.delegate(self.rig.worker())
        self.assert_failed(res, "mcp_unauthorized")
        self.assertEqual(self.rig.mcp.calls, [])

    def test_mcp_server_unreachable(self) -> None:
        dead = self.rig.mcp_proxy()
        dead.upstream_port = 1          # nothing listens there: the connection is dropped at once
        res = self.delegate(self.rig.worker(mcp_url=dead.url + "/mcp", mcp_timeout_ms=1500))
        self.assertEqual(res.final_state, FAILED, res)
        self.assertIn(res.claim["reason"], ("mcp_error", "timeout"))
        self.assertEqual(res.claim["failed_step"], "mcp_connect")
        self.assertEqual(self.rig.mcp.calls, [])

    def test_grant_for_another_delegate_cannot_be_redeemed(self) -> None:
        # the coordinator asks for a child grant naming someone else; the worker's redemption is refused
        res = self.delegate(self.rig.worker(), worker_principal="rogue")
        self.assert_failed(res, "redemption_refused")
        self.assertEqual(self.rig.mcp.calls, [])

    def test_mcp_hang_hits_the_workers_own_timeout(self) -> None:
        self.rig.mcp.mode["po_create"] = "hang"
        res = self.delegate(self.rig.worker(mcp_timeout_ms=700))
        self.assert_failed(res, "timeout")
        self.assertEqual(res.claim["failed_step"], "po_create")
        self.assertFalse(res.cancel_sent)
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])

    def test_mcp_hang_hits_the_coordinator_deadline_and_is_canceled(self) -> None:
        self.rig.mcp.mode["po_create"] = "hang"
        w, proxy = self.rig.proxied_worker(mcp_timeout_ms=25000)
        res = self.delegate(w, deadline_s=1.5)
        self.assertTrue(res.cancel_sent)
        self.assertIn(res.final_state, (CANCELED, FAILED), res)
        self.assertNotIn(COMPLETED, res.states)
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "deadline_exceeded")
        self.assertTrue(is_legal_state_sequence(res.states), res.states)
        methods = [json.loads(r["body"])["method"] for r in proxy.requests() if r["method"] == "POST"]
        self.assertIn("CancelTask", methods)                      # the cancel is on the wire
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])
        if res.claim is not None:
            self.assertEqual(res.claim["claimed_state"], "failed")
        # the worker's own view of the task agrees
        got = self.raw_rpc(w, "GetTask", {"id": res.a2a_task_id}).json()
        self.assertEqual(got["result"]["status"]["state"], res.final_state)

    def test_worker_crash_mid_task_is_reported_as_failure(self) -> None:
        w = self.rig.worker(faults=("crash-after-create",))
        res = self.delegate(w, deadline_s=6.0)
        self.assertFalse(res.ok)
        self.assertNotEqual(res.final_state, COMPLETED)
        self.assertNotIn(COMPLETED, res.states)
        self.assertIsNone(res.claim)
        self.assertEqual(res.error, "worker_unreachable")
        self.assertEqual(w.wait_exit(5), 70)
        self.assertEqual(len(self.rig.mcp.tool_calls("po_create")), 1)
        self.assertEqual(self.rig.mcp.tool_calls("po_submit"), [])
        last = res.observations[-1]
        self.assertEqual((last["kind"], last["data"]["event"]), ("a2a_task_state", "transport_error"))


class Refusals(RigCase):
    def test_wrong_coordinator_token_is_refused(self) -> None:
        w = self.rig.worker()
        res = self.delegate(w, worker_token="not-the-token")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "a2a_unauthorized")
        self.assertIsNone(res.final_state)
        self.assertIsNone(res.a2a_task_id)
        self.assert_nothing_reached_backends()

    def test_missing_or_malformed_authorization_is_401(self) -> None:
        w = self.rig.worker()
        part = [{"data": {"kind": "aa.delegation.v1", "task_id": "t", "grant_id": "g", "parameters": PARAMS}}]
        for token in (None, "wrong", w.coordinator_token + "x", w.coordinator_token[:-1], "x" * 5000):
            with self.subTest(token=token):
                r = self.raw_send(w, part, token=token)
                self.assertEqual(r.status_code, 401)
                self.assertIn("bearer", r.headers.get("www-authenticate", "").lower())
        # other methods are closed too
        self.assertEqual(self.raw_rpc(w, "GetTask", {"id": "x"}, token=None).status_code, 401)
        self.assertEqual(self.raw_rpc(w, "CancelTask", {"id": "x"}, token=None).status_code, 401)
        self.assert_nothing_reached_backends()

    def test_unsupported_a2a_version_is_refused(self) -> None:
        w = self.rig.worker()
        part = [{"data": {"kind": "aa.delegation.v1", "task_id": "t", "grant_id": "g", "parameters": PARAMS}}]
        for version in ("0.3", "2.0", None):
            with self.subTest(version=version):
                r = self.raw_send(w, part, version=version)
                self.assertEqual(r.status_code, 200)     # the refusal is in the body, not the status
                body = r.json()
                self.assertNotIn("result", body)
                self.assertEqual(body["error"]["code"], -32009)
        self.assert_nothing_reached_backends()

    def test_malformed_delegation_is_rejected_cleanly(self) -> None:
        w = self.rig.worker()
        good = {"kind": "aa.delegation.v1", "task_id": "task-x", "grant_id": "grant-x", "parameters": PARAMS}
        line = PARAMS["lines"][0]
        cases = {
            "unknown kind": [{"data": {**good, "kind": "aa.delegation.v2"}}],
            "no kind": [{"data": {k: v for k, v in good.items() if k != "kind"}}],
            "missing grant_id": [{"data": {k: v for k, v in good.items() if k != "grant_id"}}],
            "credential smuggled as extra field": [{"data": {**good, "access_token": "abc"}}],
            "extra parameter": [{"data": {**good, "parameters": {**PARAMS, "ship_to": "elsewhere"}}}],
            "negative quantity": [{"data": {**good, "parameters": {**PARAMS, "lines": [{**line, "qty": -1}]}}}],
            "fractional quantity": [{"data": {**good, "parameters": {**PARAMS, "lines": [{**line, "qty": 1.5}]}}}],
            "no lines": [{"data": {**good, "parameters": {**PARAMS, "lines": []}}}],
            "bad currency": [{"data": {**good, "parameters": {**PARAMS, "currency": "dollars"}}}],
            "empty task_id": [{"data": {**good, "task_id": ""}}],
            "text only": [{"text": "please buy three widgets"}],
            "two data parts": [{"data": good}, {"data": good}],
            "data is a list": [{"data": [good]}],
        }
        for name, parts in cases.items():
            with self.subTest(case=name):
                r = self.raw_send(w, parts)
                self.assertEqual(r.status_code, 200)
                task = r.json()["result"]["task"]
                self.assertEqual(task["status"]["state"], REJECTED)
                claims = [p["data"] for a in task.get("artifacts", []) for p in a["parts"] if "data" in p]
                self.assertEqual(len(claims), 1)
                self.assertEqual(claims[0]["kind"], "aa.claim.v1")
                self.assertEqual(claims[0]["claimed_state"], "failed")
                self.assertEqual(claims[0]["reason"], "invalid_delegation")
        self.assert_nothing_reached_backends()
        self.assertIsNone(w.proc.poll(), "the worker died on malformed input")
        # and it still works afterwards
        self.assertEqual(self.delegate(w).final_state, COMPLETED)


if __name__ == "__main__":
    unittest.main()
