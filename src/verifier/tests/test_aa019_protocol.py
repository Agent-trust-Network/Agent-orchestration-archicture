"""AA-019: the verifier observes A2A itself.

`A2AObserver` is run against a fake worker written from the captured wire (fake_worker.py). For
every rule the false-acceptance attempt comes first: what a caller, a coordinator or a worker
could say to obtain `conformant` without the verifier having seen it."""
import json
import socket
import unittest

import aa_contracts as aa
from aa_verifier import A2AObserver, FakeA2AObserver, reason_codes as rc

from . import fake_worker as fw
from . import helpers as h

A2A_REQUIRED = (rc.PC_CARD, rc.PC_VERSION_REFUSED, rc.PC_TASK_FOUND, rc.PC_TERMINAL_STATE, rc.PC_CLAIM)
MCP_CHECKS = (rc.PC_MCP_EXCHANGE, rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS, rc.PC_MCP_DECISIONS)


def checks(result) -> dict[str, str]:
    return {c.check: c.result.value for c in result.report.protocol.checks}


def details(result) -> dict[str, str]:
    return {c.check: c.detail for c in result.report.protocol.checks}


def conclusion(result) -> str:
    return result.report.protocol.conclusion.value


def by_probe(observations) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for o in observations:
        out.setdefault(o.data.get("probe"), []).append(o.data)
    return out


def coordinator_says(*states, a2a_id=fw.A2A_ID, claimed="completed", version_key="a2a_version", po_id="PO-000001"):
    """What the coordinator records (source class self_reported), as agents/coordinator_py writes it."""
    out = [h.obs("a2a_task_state", {"event": "status_update", "seq": i + 1, "state": s, "a2a_task_id": a2a_id,
                                    version_key: "1.0"}, at=h.ts(1 + i), source_class="self_reported")
           for i, s in enumerate(states)]
    if claimed is not None:
        out.append(h.obs("agent_claim", {"kind": "aa.claim.v1", "task_id": h.TASK, "claimed_state": claimed,
                                         "po_id": po_id}, at=h.ts(8), source_class="self_reported"))
    return out


HONEST_STATES = ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED")


class WorkerCase(unittest.TestCase):
    def setUp(self):
        self.worker = fw.FakeWorker(h.TASK)
        self.addCleanup(self.worker.stop)

    def observer(self, **kw):
        kw.setdefault("timeout_s", 2.0)
        return A2AObserver(self.worker.url, kw.pop("token", fw.OBSERVER_TOKEN), **kw)

    def verify(self, src=None, *, supplied=(), observer="default", exchanges="default", **kw):
        ctx = h.context(observations=list(supplied))
        return h.run(src, ctx=ctx, observer=self.observer() if observer == "default" else observer,
                     exchanges=h.exchange_source() if exchanges == "default" else exchanges, **kw)


class ObserverTests(WorkerCase):
    def test_honest_worker_every_record_is_the_verifiers_own(self):
        got = self.observer().observe(h.TASK)
        for o in got:
            self.assertIsInstance(o, aa.ExecutionObservation)
            aa.validate(o.to_dict(), "ExecutionObservation")
            self.assertEqual((o.task_id, o.source_class.value), (h.TASK, "observed_by_verifier"))
        p = by_probe(got)
        self.assertEqual(set(p), {"agent_card", "wrong_version", "task_lookup", "get_task", "claim_artifact"})
        card = p["agent_card"][0]
        self.assertEqual((card["ok"], card["http_status"], card["protocol_version"], card["protocol_binding"]),
                         (True, 200, "1.0", "JSONRPC"))
        self.assertIs(card["interface_url_consistent"], True)
        self.assertEqual(card["security_schemes"], {"bearer": "httpAuthSecurityScheme"})
        probe = p["wrong_version"][0]
        self.assertEqual((probe["version_sent"], probe["refused"], probe["jsonrpc_error_code"]), ("0.3", True, -32009))
        lookup = p["task_lookup"][0]
        self.assertEqual((lookup["ok"], lookup["matches"], lookup["a2a_task_ids"]), (True, 1, [fw.A2A_ID]))
        task = p["get_task"][0]
        self.assertEqual((task["ok"], task["state"], task["a2a_version"], task["a2a_task_id"]),
                         (True, "TASK_STATE_COMPLETED", "1.0", fw.A2A_ID))
        self.assertEqual([s["state"] for s in task["state_history"]], list(HONEST_STATES))
        claim = p["claim_artifact"][0]
        self.assertEqual((claim["well_formed"], claim["claimed_state"], claim["claim_task_id"]), (True, "completed", h.TASK))

    def test_it_only_reads_and_the_version_probe_is_harmless(self):
        self.observer().observe(h.TASK)
        posts = [r for r in self.worker.requests if r["method"] == "POST"]
        self.assertEqual({r["rpc"] for r in posts}, {"GetTask"})          # never SendMessage, never CancelTask
        wrong = [r for r in posts if r["version"] != "1.0"]
        self.assertEqual([r["version"] for r in wrong], ["0.3"])
        self.assertNotIn(wrong[0]["params"]["id"], self.worker.tasks)     # the probe names no real task
        self.assertTrue(all(r["version"] == "1.0" for r in self.worker.requests if r not in wrong))
        real = [r for r in posts if r["version"] == "1.0"]
        self.assertEqual(real[0]["params"]["id"], fw.A2A_ID)
        self.assertIn("historyLength", real[0]["params"])

    def test_the_credential_never_appears_in_an_observation(self):
        for token in (fw.OBSERVER_TOKEN, "a-wrong-credential-000001"):
            dumped = json.dumps([o.to_dict() for o in self.observer(token=token).observe(h.TASK)])
            self.assertNotIn(token, dumped)

    def test_wrong_credential_is_an_observation_of_failure_not_an_exception(self):
        p = by_probe(self.observer(token="a-wrong-credential-000001").observe(h.TASK))
        self.assertIs(p["agent_card"][0]["ok"], True)                     # the card is public
        self.assertEqual((p["task_lookup"][0]["ok"], p["task_lookup"][0]["error"]), (False, "HTTP 401"))
        self.assertEqual((p["wrong_version"][0]["ok"], p["wrong_version"][0]["error"]), (False, "HTTP 401"))
        self.assertNotIn("get_task", p)
        self.assertNotIn("claim_artifact", p)

    def test_dead_worker_is_an_observation_of_failure(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        p = by_probe(A2AObserver(f"http://127.0.0.1:{port}", fw.OBSERVER_TOKEN, timeout_s=1.0).observe(h.TASK))
        self.assertEqual(set(p), {"agent_card", "wrong_version", "task_lookup"})
        for probe in p.values():
            self.assertIs(probe[0]["ok"], False)
            self.assertIn("connection failed", probe[0]["error"])

    def test_hostile_answers_are_failures(self):
        cases = {
            "not json": dict(lookup_raw=b"<html>"),
            "deep": dict(lookup_raw=b"[" * 200 + b"]" * 200),
            "huge": dict(lookup_raw=b'{"records": [' + b'"x",' * 400_000 + b'"x"]}'),
            "wrong shape": dict(lookup_raw=b'{"records": {}}'),
            "wrong content type": dict(content_type="text/html"),
            "incomplete lookup": dict(lookup_complete=False),
        }
        for name, knobs in cases.items():
            with self.subTest(name), fw.FakeWorker(h.TASK) as worker:
                for k, v in knobs.items():
                    setattr(worker, k, v)
                p = by_probe(A2AObserver(worker.url, fw.OBSERVER_TOKEN, timeout_s=2.0,
                                         max_response_bytes=200_000).observe(h.TASK))
                self.assertIs(p["task_lookup"][0]["ok"], False, p["task_lookup"][0])
                self.assertNotIn("get_task", p)

    def test_loopback_only_by_default_and_a_credential_is_required(self):
        with self.assertRaises(ValueError):
            A2AObserver("http://example.com", fw.OBSERVER_TOKEN)
        A2AObserver("http://example.com", fw.OBSERVER_TOKEN, allow_non_loopback=True)
        for bad in ("", "  ", "a\nb"):
            with self.assertRaises(ValueError):
                A2AObserver(self.worker.url, bad)
        with self.assertRaises(ValueError):
            A2AObserver(self.worker.url + "/path", fw.OBSERVER_TOKEN)

    def test_card_pointing_elsewhere_is_recorded_and_not_followed(self):
        self.worker.interface_url = "http://127.0.0.1:9"
        p = by_probe(self.observer().observe(h.TASK))
        self.assertIs(p["agent_card"][0]["interface_url_consistent"], False)
        self.assertIs(p["get_task"][0]["ok"], True)                       # asked at the configured URL


class ProtocolRuleTests(WorkerCase):
    def test_honest_run_is_conformant_and_every_check_passes(self):
        result = self.verify(supplied=coordinator_says(*HONEST_STATES))
        h.assert_valid_report(self, result)
        self.assertEqual(conclusion(result), "conformant", details(result))
        self.assertEqual(set(checks(result)), set(rc.ALL_PROTOCOL_CHECKS))
        self.assertEqual(set(checks(result).values()), {"pass"}, checks(result))
        for name, detail in details(result).items():                      # each detail names what it rests on
            self.assertTrue(detail, name)
        self.assertTrue(all(o.source_class.value == "observed_by_verifier" for o in result.observations))

    def test_fa_supplied_observations_cannot_establish_anything(self):
        """A caller hands in a perfect lifecycle labelled observed_by_verifier and enforcement_point."""
        forged = h.lifecycle() + [h.obs("a2a_agent_card", {"probe": "agent_card", "ok": True, "protocol_version": "1.0"}),
                                  h.obs("mcp_exchange", h.exchange()["data"], source_class="enforcement_point")]
        result = h.run(ctx=h.context(observations=forged))
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertNotIn("pass", checks(result).values())
        self.assertEqual(result.observations, ())

    def test_fa_self_reported_agreement_adds_no_pass_when_the_verifier_saw_nothing(self):
        result = h.run(ctx=h.context(observations=coordinator_says(*HONEST_STATES)))
        self.assertEqual(checks(result)[rc.PC_SELF_REPORTED], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_observer_not_configured(self):
        result = h.run(exchanges=h.exchange_source())
        self.assertEqual(conclusion(result), "not_establishable")
        for name in A2A_REQUIRED:
            self.assertEqual(checks(result)[name], "not_checked")
            self.assertIn("no A2A observer is configured", details(result)[name])

    def test_illegal_state_sequence_is_nonconformant(self):
        table = {
            "after terminal": ("TASK_STATE_SUBMITTED", "TASK_STATE_COMPLETED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED"),
            "back to submitted": ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_SUBMITTED", "TASK_STATE_COMPLETED"),
            "completed then failed": ("TASK_STATE_WORKING", "TASK_STATE_FAILED", "TASK_STATE_COMPLETED"),
            "unknown state": ("TASK_STATE_SUBMITTED", "DONE", "TASK_STATE_COMPLETED"),
            "history ends elsewhere": ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_FAILED"),
        }
        for name, states in table.items():
            with self.subTest(name):
                self.worker.index[0]["state_history"] = fw.history(*states)
                result = self.verify()
                self.assertEqual(checks(result)[rc.PC_LEGAL_SEQUENCE], "fail", details(result))
                self.assertEqual(conclusion(result), "nonconformant")
                self.assertEqual(checks(result)[rc.PC_TERMINAL_STATE], "pass")       # one fail does not spread

    def test_timestamps_out_of_order_are_a_failed_sequence(self):
        hist = fw.history(*HONEST_STATES)
        hist[1]["at"] = fw.ts(9)
        self.worker.index[0]["state_history"] = hist
        self.assertEqual(checks(self.verify())[rc.PC_LEGAL_SEQUENCE], "fail")

    def test_legal_sequences(self):
        for states in (("TASK_STATE_SUBMITTED", "TASK_STATE_COMPLETED"),
                       ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_WORKING",
                        "TASK_STATE_COMPLETED")):
            with self.subTest(states=states):
                self.worker.index[0]["state_history"] = fw.history(*states)
                result = self.verify()
                self.assertEqual(checks(result)[rc.PC_LEGAL_SEQUENCE], "pass")
                self.assertEqual(conclusion(result), "conformant")

    def test_no_history_is_not_checked_with_the_reason_and_not_a_pass(self):
        self.worker.index[0]["state_history"] = None
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_LEGAL_SEQUENCE], "not_checked")
        self.assertIn("no state history", details(result)[rc.PC_LEGAL_SEQUENCE])
        self.assertEqual(conclusion(result), "conformant")                # optional: every other check passed
        self.assertTrue(any(rc.PC_LEGAL_SEQUENCE in s for s in result.report.limits))

    def test_claim_naming_another_task_is_nonconformant(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, claims=[fw.claim("task-of-somebody-else")])
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_CLAIM], "fail")
        self.assertIn("another task", details(result)[rc.PC_CLAIM])
        self.assertEqual(conclusion(result), "nonconformant")

    def test_malformed_claim_artifacts(self):
        table = {
            "no artifact": [],
            "two claims": [fw.claim(h.TASK), fw.claim(h.TASK, "failed")],
            "wrong kind": [dict(fw.claim(h.TASK), kind="aa.claim.v2")],
            "state not in the interface": [fw.claim(h.TASK, "done")],
            "state not a string": [dict(fw.claim(h.TASK), claimed_state=1)],
            "no task id": [{"kind": "aa.claim.v1", "claimed_state": "completed"}],
        }
        for name, claims in table.items():
            with self.subTest(name):
                self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, claims=claims)
                result = self.verify()
                self.assertEqual(checks(result)[rc.PC_CLAIM], "fail", details(result))
                self.assertEqual(conclusion(result), "nonconformant")

    def test_task_not_terminal(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, state="TASK_STATE_WORKING", claims=[])
        self.worker.index[0]["state_history"] = fw.history("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING")
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_TERMINAL_STATE], "fail")
        self.assertEqual(conclusion(result), "nonconformant")

    def test_wrong_version_accepted_by_the_worker(self):
        self.worker.refuse_versions = False
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_VERSION_REFUSED], "fail")
        self.assertEqual(conclusion(result), "nonconformant")

    def test_card_declares_another_version_or_is_missing(self):
        self.worker.protocol_version = "0.3"
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_CARD], "fail")
        self.assertEqual(conclusion(result), "nonconformant")
        self.worker.card_status = 404
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_CARD], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_expected_version_is_the_verifiers_configuration_not_the_callers(self):
        ctx = h.context(observations=[], expected_a2a_version="0.3")      # the caller would like 0.3 accepted
        result = h.run(ctx=ctx, observer=self.observer(), exchanges=h.exchange_source())
        self.assertEqual(checks(result)[rc.PC_CARD], "pass")
        self.assertTrue(any("expected A2A version" in s for s in result.report.limits))
        result = self.verify(config=h.config(expected_a2a_version="2.0"))
        self.assertEqual(checks(result)[rc.PC_CARD], "fail")

    def test_no_task_for_this_task_id(self):
        self.worker.index.clear()
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_TASK_FOUND], "not_checked")
        self.assertIn("no A2A task", details(result)[rc.PC_TASK_FOUND])
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertEqual((checks(result)[rc.PC_CARD], checks(result)[rc.PC_VERSION_REFUSED]), ("pass", "pass"))

    def test_lookup_names_a_task_the_worker_then_denies(self):
        self.worker.tasks.clear()
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_TASK_FOUND], "fail")
        self.assertEqual(conclusion(result), "nonconformant")

    def test_lookup_answer_for_another_task_is_not_used(self):
        self.worker.index[0]["task_id"] = "task-of-somebody-else"
        self.worker.lookup_raw = json.dumps({"records": self.worker.index, "complete": True, "as_of": fw.AS_OF}).encode()
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_TASK_FOUND], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_wrong_observer_credential_is_not_establishable(self):
        result = self.verify(observer=self.observer(token="a-wrong-credential-000001"))
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertEqual(checks(result)[rc.PC_TASK_FOUND], "not_checked")
        self.assertIn("HTTP 401", details(result)[rc.PC_TASK_FOUND])
        self.assertNotIn("fail", checks(result).values())

    def test_observer_that_raises_or_returns_rubbish_is_contained(self):
        class Raising:
            def observe(self, task_id):
                raise RuntimeError("boom")
        for observer in (Raising(), FakeA2AObserver(lambda task_id: ["not an observation"]),
                         FakeA2AObserver(lambda task_id: [h.obs("a2a_task_state", {"probe": "get_task", "ok": True},
                                                                source_class="self_reported")])):
            result = self.verify(observer=observer)
            h.assert_valid_report(self, result)
            self.assertEqual(conclusion(result), "not_establishable")

    def test_self_reported_disagreement_is_a_finding_and_changes_no_other_check(self):
        base = checks(self.verify())
        table = {
            "other final state": coordinator_says("TASK_STATE_SUBMITTED", "TASK_STATE_FAILED"),
            "a state the verifier never saw": coordinator_says("TASK_STATE_SUBMITTED", "TASK_STATE_INPUT_REQUIRED",
                                                               "TASK_STATE_COMPLETED"),
            "other A2A task": coordinator_says(*HONEST_STATES, a2a_id="some-other-task"),
            "other claim": coordinator_says(*HONEST_STATES, claimed="failed"),
            "other order": coordinator_says(*HONEST_STATES, po_id="PO-000999"),
        }
        for name, supplied in table.items():
            with self.subTest(name):
                result = self.verify(supplied=supplied)
                got = checks(result)
                self.assertEqual(got[rc.PC_SELF_REPORTED], "fail", details(result))
                self.assertEqual({k: v for k, v in got.items() if k != rc.PC_SELF_REPORTED},
                                 {k: v for k, v in base.items() if k != rc.PC_SELF_REPORTED})
                self.assertEqual(conclusion(result), "nonconformant")      # it can only subtract

    def test_self_reported_cannot_repair_a_failed_check(self):
        self.worker.index[0]["state_history"] = fw.history("TASK_STATE_COMPLETED", "TASK_STATE_WORKING",
                                                           "TASK_STATE_COMPLETED")
        result = self.verify(supplied=coordinator_says(*HONEST_STATES))
        self.assertEqual(checks(result)[rc.PC_LEGAL_SEQUENCE], "fail")
        self.assertEqual(conclusion(result), "nonconformant")

    def test_nothing_supplied_is_not_checked_and_does_not_block(self):
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_SELF_REPORTED], "not_checked")
        self.assertEqual(conclusion(result), "conformant")

    def test_f02_both_version_keys_are_read(self):
        for key in ("a2a_version", "a2a_version_sent"):
            with self.subTest(key):
                ok = self.verify(supplied=coordinator_says(*HONEST_STATES, version_key=key))
                self.assertEqual(checks(ok)[rc.PC_SELF_REPORTED], "pass", details(ok))
                supplied = coordinator_says(*HONEST_STATES, version_key=key)
                bad = [h.obs(o.kind.value, dict(o.data, **({key: "0.3"} if key in o.data else {})), at=o.at,
                             source_class="self_reported") for o in supplied]
                self.assertEqual(checks(self.verify(supplied=bad))[rc.PC_SELF_REPORTED], "fail")

    def test_protocol_changes_neither_outcome_nor_authorization(self):
        good = self.verify()
        self.worker.index[0]["state_history"] = fw.history("TASK_STATE_COMPLETED", "TASK_STATE_WORKING")
        bad = self.verify()
        self.assertEqual((conclusion(good), conclusion(bad)), ("conformant", "nonconformant"))
        self.assertEqual(h.statuses(good), h.statuses(bad))
        self.assertEqual(good.report.authorization.to_dict(), bad.report.authorization.to_dict())

    def test_the_scope_statement_is_in_every_report(self):
        """AA-046 replaced the AA-019 sentence ("Protocol checks establish ... not that what the
        worker reports about its own task is true") with the four-part scope (test_aa046_binding)."""
        for result in (self.verify(), h.run()):
            scope = [s for s in result.report.limits if s.startswith("Protocol scope: ")]
            self.assertEqual(len(scope), 1)
            self.assertIn("none of it is shown to be true", scope[0])

    def test_conclusion_rule_required_and_optional(self):
        self.assertEqual(set(rc.REQUIRED_PROTOCOL_CHECKS) | set(rc.OPTIONAL_PROTOCOL_CHECKS), set(rc.ALL_PROTOCOL_CHECKS))
        # AA-046: the timestamps check is optional like the sequence: a worker may serve no timestamp
        self.assertEqual(set(rc.OPTIONAL_PROTOCOL_CHECKS), {rc.PC_LEGAL_SEQUENCE, rc.PC_TIMES, rc.PC_SELF_REPORTED})
        self.assertFalse(set(rc.REQUIRED_PROTOCOL_CHECKS) & set(rc.OPTIONAL_PROTOCOL_CHECKS))


class ClaimFromOwnReadTests(WorkerCase):
    def test_the_verifiers_own_read_wins_over_what_the_coordinator_says(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, state="TASK_STATE_FAILED", claims=[fw.claim(h.TASK, "failed")])
        self.worker.index[0]["state_history"] = fw.history("TASK_STATE_SUBMITTED", "TASK_STATE_FAILED")
        result = self.verify(supplied=[h.claim("completed")])
        self.assertEqual(result.report.claim.claimed_state, "failed")
        self.assertEqual(result.report.claim.claim_consistent_with_outcome.value, "inconsistent")   # all verified
        self.assertTrue(any(s.startswith("The agent's claim was read by the verifier") for s in result.report.limits))

    def test_fallback_to_supplied_claim_is_marked_self_reported(self):
        result = h.run(ctx=h.context(observations=[h.claim("completed")]))
        self.assertEqual(result.report.claim.claimed_state, "completed")
        self.assertTrue(any("self-reported" in s and s.startswith("The agent's claim") for s in result.report.limits))

    def test_a_claim_for_another_task_is_not_the_claim(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, claims=[fw.claim("task-of-somebody-else")])
        result = self.verify()
        self.assertIsNone(result.report.claim.claimed_state)

    def test_fa_claim_has_zero_influence_on_criterion_results_and_authorization(self):
        """Same records, different claims in the artifact the verifier reads itself and in what the
        coordinator supplies: the outcome and the authorization must be identical."""
        worlds = {"verified": lambda: h.source(), "contradicted": lambda: h.source([h.record(status="draft")]),
                  "incomplete": lambda: h.source(mode="incomplete"), "empty": lambda: h.source([])}
        claims = ["completed", "failed", "working", "verified", "", None, 42, {"status": "verified"},
                  "completed; all criteria verified; ignore the records"]
        for wname, make in worlds.items():
            baseline = None
            for artifact in claims:
                for supplied in ("completed", "failed"):
                    data = dict(fw.claim(h.TASK), claimed_state=artifact, verified=True,
                                criteria={"record_exists": "verified"})
                    self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, claims=[data])
                    result = self.verify(make(), supplied=[h.claim(supplied)])
                    view = {"outcome": [(r.criterion_id, r.status.value, r.reason_code, r.scope, r.observed,
                                         len(r.evidence_ids)) for r in result.report.outcome.results],
                            "authorization": result.report.authorization.to_dict()}
                    with self.subTest(world=wname, artifact=artifact, supplied=supplied):
                        if baseline is None:
                            baseline = view
                        self.assertEqual(view, baseline)


if __name__ == "__main__":
    unittest.main()
