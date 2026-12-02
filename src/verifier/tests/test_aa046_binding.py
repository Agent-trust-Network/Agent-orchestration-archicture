"""AA-046 (review R4-02, R4-04, R4-07, R4-08): `conformant` says only what it establishes.

For every rule the false-acceptance attempt comes first: a server the requester never registered,
a worker that reports work nothing else shows, activity by somebody else, an old protocol version,
a claim or a timestamp that contradicts the worker's own task. Fake worker (fake_worker.py) and
fake sources; the real-stack equivalents are in test_aa046_realstack.py."""
import unittest

import aa_contracts as aa
from aa_verifier import ExpectedWorker, IntentRegistry, RegistryError, reason_codes as rc, render_text
from aa_verifier.limits import RESIDUAL_WINDOW_LIMIT
from aa_verifier.protocol import CAVEAT_PREFIX, SCOPE_PREFIX

from . import fake_worker as fw
from . import helpers as h
from .test_aa019_protocol import WorkerCase, checks, conclusion, details

WORKER_ID = h.WORKER["principal_id"]
NEW_CHECKS = (rc.PC_WORKER_REGISTERED, rc.PC_DELEGATION, rc.PC_TIMES, rc.PC_CLAIM_STATE, rc.PC_WORKER_GRANT,
              rc.PC_ACTIVITY_BY_WORKER, rc.PC_CORROBORATED)


def scope(result) -> str:
    found = [s for s in result.report.limits if s.startswith(SCOPE_PREFIX)]
    assert len(found) == 1, found
    return found[0]


def caveats(result) -> list[str]:
    return [s for s in result.report.limits if s.startswith(CAVEAT_PREFIX)]


def redemption(actor=WORKER_ID, grant_id=h.GRANT) -> dict:
    return {"seq": 3, "at": h.ts(2), "event": "token_issued", "actor": actor, "grant_id": grant_id, "task_id": h.TASK,
            "token_fp": "0a1b2c3d", "redemption": 1}


class Registration(unittest.TestCase):
    def test_the_expected_worker_is_registered_with_the_intent_and_cannot_be_replaced(self):
        reg = IntentRegistry()
        worker = ExpectedWorker("http://127.0.0.1:4000/", WORKER_ID)
        digest = reg.register(h.intent(), worker)
        self.assertEqual(digest, reg.register(h.intent()))                       # the intent's hash, as before
        self.assertEqual(reg.expected_worker(h.TASK), ExpectedWorker("http://127.0.0.1:4000", WORKER_ID))
        self.assertRegex(reg.expected_worker_sha256(h.TASK), r"^[0-9a-f]{64}$")
        reg.register(h.intent(), {"a2a_url": "http://127.0.0.1:4000", "principal_id": WORKER_ID})    # idempotent
        for other in (ExpectedWorker("http://127.0.0.1:4001", WORKER_ID), ExpectedWorker("http://127.0.0.1:4000", "rogue")):
            with self.assertRaises(RegistryError):
                reg.register(h.intent(), other)
        self.assertIsNone(reg.expected_worker("task-unknown"))

    def test_the_hash_covers_the_task_the_url_and_the_principal(self):
        def sha(task, url, who):
            reg = IntentRegistry()
            reg.register(h.intent(task_id=task), ExpectedWorker(url, who))
            return reg.expected_worker_sha256(task)
        base = sha("t-1", "http://127.0.0.1:4000", "w")
        self.assertEqual(base, sha("t-1", "http://127.0.0.1:4000/", "w"))
        self.assertEqual(len({base, sha("t-2", "http://127.0.0.1:4000", "w"), sha("t-1", "http://127.0.0.1:4001", "w"),
                              sha("t-1", "http://127.0.0.1:4000", "x")}), 4)

    def test_unusable_registrations_are_refused(self):
        for url, who in (("ftp://127.0.0.1", "w"), ("http://u:p@127.0.0.1", "w"), ("http://127.0.0.1/?x=1", "w"),
                         ("", "w"), ("http://127.0.0.1", ""), ("http://127.0.0.1", "a\nb")):
            with self.subTest(url=url, who=who), self.assertRaises(RegistryError):
                ExpectedWorker(url, who)


class WhichServer(WorkerCase):
    def test_fa_no_registered_worker_nothing_is_observed(self):
        """R4-02: the server observed used to be whatever the verifier's operator configured."""
        result = self.verify(worker=None)
        self.assertEqual(conclusion(result), "not_establishable", details(result))
        self.assertEqual(checks(result)[rc.PC_WORKER_REGISTERED], "not_checked")
        self.assertIn("registered no worker", details(result)[rc.PC_WORKER_REGISTERED])
        self.assertEqual(self.worker.requests, [])                               # not one request went out
        self.assertEqual(result.observations, ())
        self.assertIn("no A2A server was observed", scope(result))
        self.assertFalse([s for s in result.report.limits if s.startswith("expected_worker_sha256=")])

    def test_fa_observer_pointed_at_another_server_than_the_registered_one(self):
        with fw.FakeWorker(h.TASK) as elsewhere:
            result = self.verify(worker=ExpectedWorker(elsewhere.url, WORKER_ID))
            self.assertEqual(conclusion(result), "not_establishable")
            self.assertEqual(checks(result)[rc.PC_WORKER_REGISTERED], "not_checked")
            self.assertIn("another server", details(result)[rc.PC_WORKER_REGISTERED])
            self.assertEqual((self.worker.requests, elsewhere.requests), ([], []))
            self.assertIn(f"registered the A2A server at {elsewhere.url}", scope(result))
            self.assertIn("did not observe it", scope(result))

    def test_registered_and_observed_is_stated_with_the_registration_hash(self):
        result = self.verify()
        self.assertEqual(conclusion(result), "conformant", details(result))
        # every check passes except the optional comparison with self-reported records: none were supplied
        self.assertEqual({k: v for k, v in checks(result).items() if k != rc.PC_SELF_REPORTED},
                         {k: "pass" for k in rc.ALL_PROTOCOL_CHECKS if k != rc.PC_SELF_REPORTED})
        self.assertEqual(checks(result)[rc.PC_SELF_REPORTED], "not_checked")
        self.assertIn(self.worker.url, details(result)[rc.PC_WORKER_REGISTERED])
        hashes = [s for s in result.report.limits if s.startswith("expected_worker_sha256=")]
        self.assertEqual(len(hashes), 1)
        reg = IntentRegistry()
        reg.register(h.intent(), ExpectedWorker(self.worker.url, WORKER_ID))
        self.assertEqual(hashes[0], "expected_worker_sha256=" + reg.expected_worker_sha256(h.TASK))

    def test_the_caller_cannot_name_the_worker(self):
        """Nothing in the context or in supplied observations chooses the server."""
        supplied = [h.obs("a2a_agent_card", {"probe": "agent_card", "ok": True, "url": "http://127.0.0.1:9",
                                             "protocol_version": "1.0"})]
        result = self.verify(worker=None, supplied=supplied)
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertEqual(self.worker.requests, [])


class RecordsTheWorkerDoesNotControl(WorkerCase):
    def test_fa_registered_worker_holds_no_grant_of_the_task(self):
        """The tree ends at the coordinator: nobody delegated to the registered worker."""
        coordinator_only = [h.grant(grant_id=h.ROOT_GRANT, delegator=h.ALICE, delegate=h.COORD)]
        result = self.verify(grants=coordinator_only, pep_log=[], exchanges=h.exchange_source([]))
        self.assertEqual(checks(result)[rc.PC_WORKER_GRANT], "not_checked")
        self.assertIn(f"none for {WORKER_ID}", details(result)[rc.PC_WORKER_GRANT])
        self.assertNotEqual(conclusion(result), "conformant")

    def test_fa_the_work_was_done_by_another_principal(self):
        """The registered worker is somebody else than the principal the enforcement point saw."""
        result = self.verify(worker=ExpectedWorker(self.worker.url, "agent:somebody-else"))
        self.assertEqual(checks(result)[rc.PC_ACTIVITY_BY_WORKER], "fail", details(result))
        self.assertIn(WORKER_ID, details(result)[rc.PC_ACTIVITY_BY_WORKER])
        self.assertEqual(conclusion(result), "nonconformant")
        self.assertEqual(checks(result)[rc.PC_WORKER_GRANT], "not_checked")      # no grant for that principal either

    def test_fa_one_exchange_by_another_principal_among_the_workers(self):
        stray = h.exchange(None, method="tools/list", tool=None, principal_id=h.COORD["principal_id"], seq=2)
        result = self.verify(exchanges=h.exchange_source([h.exchange(), stray]))
        self.assertEqual(checks(result)[rc.PC_ACTIVITY_BY_WORKER], "fail")
        self.assertEqual(conclusion(result), "nonconformant")

    def test_fa_completed_task_that_nothing_else_shows(self):
        """R4-02 C02 / the earlier ruling: no MCP request, no decision, no redemption, and the worker
        says completed. That was `conformant`."""
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]))
        self.assertEqual(checks(result)[rc.PC_CORROBORATED], "not_checked", details(result))
        self.assertIn("no record the worker does not control", details(result)[rc.PC_CORROBORATED])
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertIn("Nothing here is corroborated", scope(result).replace("corroborated: ", ""))
        self.assertNotIn("fail", checks(result).values())

    def test_a_failed_task_that_nothing_else_shows_is_not_conformant_either(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, state="TASK_STATE_FAILED", claims=[fw.claim(h.TASK, "failed")])
        self.worker.index[0]["state_history"] = fw.history("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_FAILED")
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]))
        self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_a_redemption_recorded_by_the_authorization_server_no_longer_corroborates(self):
        """AA-050 (R5-02 A01): a token request is not taking part in the MCP exchange."""
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]),
                             grant_source=h.grant_source(events=[redemption()]))
        self.assertEqual(checks(result)[rc.PC_CORROBORATED], "not_checked", details(result))
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertNotIn("redemption(s) of a grant", scope(result))
        self.assertTrue(any("recorded no MCP request" in c for c in caveats(result)), caveats(result))

    def test_fa_a_redemption_by_somebody_else_does_not(self):
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]),
                             grant_source=h.grant_source(events=[redemption(actor=h.COORD["principal_id"])]))
        self.assertEqual(checks(result)[rc.PC_CORROBORATED], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_supplied_observations_do_not_corroborate(self):
        forged = [h.obs("mcp_exchange", h.exchange()["data"], source_class="enforcement_point")]
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]), supplied=forged)
        self.assertEqual(checks(result)[rc.PC_CORROBORATED], "not_checked")

    def test_unreadable_records_block_and_say_which(self):
        result = self.verify(h.source([]), exchanges=h.exchange_source(mode="error"), pep_log=[])
        self.assertEqual(checks(result)[rc.PC_ACTIVITY_BY_WORKER], "not_checked")
        self.assertEqual(checks(result)[rc.PC_CORROBORATED], "not_checked")
        self.assertIn("exchange records were not read whole", details(result)[rc.PC_CORROBORATED])
        self.assertEqual(conclusion(result), "not_establishable")

    def test_an_exchange_record_that_names_no_principal_is_not_taken_for_the_workers(self):
        result = self.verify(exchanges=h.exchange_source([h.exchange(principal_id=None)]))
        self.assertEqual(checks(result)[rc.PC_ACTIVITY_BY_WORKER], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")


class DelegationMessage(WorkerCase):
    def set_delegation(self, *parts):
        task = fw.task(h.TASK)
        task["history"][0]["parts"] = [{"data": p, "mediaType": "application/json"} for p in parts]
        self.worker.tasks[fw.A2A_ID] = task

    def test_fa_the_a2a_task_was_started_for_another_task(self):
        """R4-02 C09 / C08: only the lookup and the claim named this task."""
        self.set_delegation({"kind": "aa.delegation.v1", "task_id": "task-of-somebody-else", "grant_id": h.GRANT})
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_DELEGATION], "fail", details(result))
        self.assertIn("names another task", details(result)[rc.PC_DELEGATION])
        self.assertEqual(conclusion(result), "nonconformant")

    def test_fa_the_delegation_names_a_grant_the_authorization_server_does_not_hold_for_the_task(self):
        self.set_delegation({"kind": "aa.delegation.v1", "task_id": h.TASK, "grant_id": "grant-made-up"})
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_DELEGATION], "fail")
        self.assertIn("does not hold for this task", details(result)[rc.PC_DELEGATION])

    def test_fa_the_delegation_names_a_grant_held_by_somebody_else(self):
        self.set_delegation({"kind": "aa.delegation.v1", "task_id": h.TASK, "grant_id": h.ROOT_GRANT})
        result = self.verify(grants=h.tree())
        self.assertEqual(checks(result)[rc.PC_DELEGATION], "fail")
        self.assertIn("not by the registered worker", details(result)[rc.PC_DELEGATION])

    def test_fa_no_delegation_message_is_served(self):
        self.set_delegation()
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_DELEGATION], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_two_delegation_messages(self):
        one = {"kind": "aa.delegation.v1", "task_id": h.TASK, "grant_id": h.GRANT}
        self.set_delegation(one, one)
        self.assertEqual(checks(self.verify())[rc.PC_DELEGATION], "fail")

    def test_the_parameters_of_the_delegation_are_not_kept(self):
        result = self.verify()
        task = [o.data for o in result.observations if o.data.get("probe") == "get_task"][0]
        self.assertEqual((task["delegation_parts"], task["delegation_task_id"], task["delegation_grant_id"]),
                         (1, h.TASK, h.GRANT))
        self.assertNotIn("V-100", aa.canonical_json([o.to_dict() for o in result.observations]).decode())


class WorkersOwnAccount(WorkerCase):
    def test_fa_claim_of_completion_on_a_task_that_did_not_complete(self):
        """R4-07 C04."""
        for state in ("TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"):
            with self.subTest(state):
                self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, state=state)       # the claim says completed
                self.worker.index[0]["state_history"] = fw.history("TASK_STATE_SUBMITTED", state)
                result = self.verify()
                self.assertEqual(checks(result)[rc.PC_CLAIM_STATE], "fail", details(result))
                self.assertEqual(conclusion(result), "nonconformant")
                self.assertEqual(checks(result)[rc.PC_CLAIM], "pass")              # well formed; that is another check

    def test_fa_claim_of_failure_on_a_completed_task(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, claims=[fw.claim(h.TASK, "failed")])
        self.assertEqual(checks(self.verify())[rc.PC_CLAIM_STATE], "fail")

    def test_failed_claims_go_with_failed_canceled_and_rejected(self):
        for state in ("TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"):
            with self.subTest(state):
                self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, state=state, claims=[fw.claim(h.TASK, "failed")])
                self.worker.index[0]["state_history"] = fw.history("TASK_STATE_SUBMITTED", state)
                result = self.verify()
                self.assertEqual(checks(result)[rc.PC_CLAIM_STATE], "pass", details(result))
                self.assertEqual(conclusion(result), "conformant")

    def test_fa_timestamps_outside_the_task_window(self):
        """R4-07 C05: a history dated 2020, or 2036, passed."""
        for year, word in (("2020", "before the task window began"), ("2036", "after the verifier began collecting")):
            with self.subTest(year):
                hist = fw.history("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED")
                for entry in hist:
                    entry["at"] = entry["at"].replace("2026", year)
                self.worker.index[0]["state_history"] = hist
                self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, at=hist[-1]["at"])
                result = self.verify()
                self.assertEqual(checks(result)[rc.PC_TIMES], "fail", details(result))
                self.assertIn(word, details(result)[rc.PC_TIMES])
                self.assertEqual(checks(result)[rc.PC_LEGAL_SEQUENCE], "pass")     # in order, all the same
                self.assertEqual(conclusion(result), "nonconformant")

    def test_the_status_timestamp_alone_outside_the_window(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, at="2026-11-16T10:00:16.001Z")     # completed_at is 10:00:10
        self.assertEqual(checks(self.verify())[rc.PC_TIMES], "fail")

    def test_tolerance_is_configuration(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, at="2026-11-16T10:00:14.000Z")     # 4 s after completed_at
        self.assertEqual(checks(self.verify())[rc.PC_TIMES], "pass")
        self.assertEqual(checks(self.verify(config=h.config(timestamp_tolerance_s=1.0)))[rc.PC_TIMES], "fail")

    def test_a_timestamp_that_is_not_one(self):
        self.worker.tasks[fw.A2A_ID] = fw.task(h.TASK, at="yesterday")
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_TIMES], "fail")
        self.assertNotIn("yesterday", details(result)[rc.PC_TIMES])

    def test_no_timestamp_at_all_is_not_checked_and_said(self):
        task = fw.task(h.TASK)
        del task["status"]["timestamp"]
        self.worker.tasks[fw.A2A_ID] = task
        self.worker.index[0]["state_history"] = None
        result = self.verify()
        self.assertEqual((checks(result)[rc.PC_TIMES], checks(result)[rc.PC_LEGAL_SEQUENCE]), ("not_checked", "not_checked"))
        self.assertEqual(conclusion(result), "conformant")                       # withheld history blocks nothing by itself
        said = " ".join(caveats(result))
        self.assertIn("no state history", said)
        self.assertIn("no timestamp", said)

    def test_fa_card_points_to_another_server_or_also_lists_another_version(self):
        """R4-07 C06 / C06b: the check passed on the first JSONRPC entry."""
        self.worker.interface_url = "http://127.0.0.1:9"
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_CARD], "fail", details(result))
        self.assertIn("another server", details(result)[rc.PC_CARD])
        self.worker.interface_url = None
        card = self.worker.card()
        card["supportedInterfaces"].append({"url": self.worker.url, "protocolBinding": "JSONRPC", "protocolVersion": "0.3"})
        self.worker.card = lambda: card
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_CARD], "fail", details(result))
        self.assertIn("another A2A version", details(result)[rc.PC_CARD])

    def test_a_task_the_worker_evicted_is_reported_as_evicted(self):
        """AA-047: the worker says what it dropped; the report says why there is nothing to look at."""
        import json
        self.worker.lookup_raw = json.dumps({"records": [], "complete": True, "as_of": fw.AS_OF, "evicted": [
            {"task_id": h.TASK, "a2a_task_id": fw.A2A_ID, "evicted_at": "2026-11-16T11:00:09.000Z",
             "reason": "retention_time"}]}).encode()
        result = self.verify()
        self.assertEqual(checks(result)[rc.PC_TASK_FOUND], "not_checked")
        self.assertIn("evicted it (retention_time", details(result)[rc.PC_TASK_FOUND])
        self.assertEqual(conclusion(result), "not_establishable")


class McpVersion(WorkerCase):
    OLD = "2025-06-18"

    def test_fa_tool_call_answered_under_another_version(self):
        """R4-04 X05: the order was created under 2025-06-18 and the version check passed."""
        old = h.exchange(protocol_version=self.OLD)
        result = self.verify(exchanges=h.exchange_source([old]))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "fail", details(result))
        self.assertIn("1 tool call(s)", details(result)[rc.PC_MCP_VERSION])
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "pass")             # the decision is matched all the same
        self.assertEqual(conclusion(result), "nonconformant")

    def test_fa_initialize_under_another_version_and_no_tool_call_under_it(self):
        """R4-04 X02. Decision: it fails; the expected version is configuration."""
        hello = h.exchange(None, method="initialize", tool=None, protocol_version=None,
                           protocol_version_body=self.OLD, mcp_method_header=False, mcp_name_header=False, seq=1)
        listing = h.exchange(None, method="tools/list", tool=None, protocol_version=self.OLD, seq=2)
        for extra in ([hello], [listing], [hello, listing]):
            with self.subTest(n=len(extra)):
                result = self.verify(exchanges=h.exchange_source(extra + [h.exchange(seq=3)]))
                self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "fail", details(result))
                self.assertIn("0 tool call(s)", details(result)[rc.PC_MCP_VERSION])
                self.assertEqual(conclusion(result), "nonconformant")

    def test_fa_an_exchange_without_a_status_is_not_not_answered(self):
        """R4-04: `http_status: null` made the exchange invisible to the version check."""
        blind = h.exchange(http_status=None, protocol_version=self.OLD)
        result = self.verify(exchanges=h.exchange_source([blind]))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "not_checked", details(result))
        self.assertIn("no HTTP status", details(result)[rc.PC_MCP_VERSION])
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "fail")
        self.assertNotEqual(conclusion(result), "conformant")
        both = self.verify(exchanges=h.exchange_source([h.exchange(), dict(blind, observation_id="obs-b")]))
        self.assertNotEqual(conclusion(both), "conformant")

    def test_a_request_the_server_refused_negotiated_nothing(self):
        refused = h.exchange(None, http_status=400, protocol_version=self.OLD, method="tools/list", tool=None, seq=1)
        result = self.verify(exchanges=h.exchange_source([refused, h.exchange(seq=2)]))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "pass", details(result))
        self.assertEqual(conclusion(result), "conformant")

    def test_other_success_statuses_count_as_answered(self):
        accepted = h.exchange(None, http_status=202, protocol_version=self.OLD, method="notifications/initialized",
                              tool=None, seq=1)
        result = self.verify(exchanges=h.exchange_source([accepted, h.exchange(seq=2)]))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "fail")


class UnattributedRequests(WorkerCase):
    def minute(self, **reasons):
        return {"minute": "2026-11-16T10:00:00Z", "total": sum(reasons.values()), "by_reason": reasons,
                "by_version": {"(none)": sum(reasons.values())}}

    def test_they_are_information_and_never_a_failure_of_the_task(self):
        source = h.exchange_source(unattributed=[self.minute(no_token=100_000, unknown_token=7)])
        result = self.verify(exchanges=source)
        self.assertEqual(conclusion(result), "conformant", details(result))
        said = [s for s in result.report.limits if s.startswith("The enforcement point saw ")]
        self.assertEqual(len(said), 1)
        self.assertIn("100007 MCP request(s) it could not attribute to any task", said[0])
        self.assertIn("no_token: 100000", said[0])
        self.assertIn("count against no task", said[0])
        asked = [q for q in source.calls if q["collection"] == "mcp_unattributed"]
        self.assertEqual(asked, [{"collection": "mcp_unattributed", "from": "2026-11-16T10:00:01.000000Z",
                                  "to": "2026-11-16T10:00:10.000000Z"}])
        self.assertIn(said[0], render_text(result.report, h.intent()).replace("\n    ", " "))

    def test_none_seen_is_not_mentioned(self):
        self.assertFalse([s for s in self.verify().report.limits if s.startswith("The enforcement point saw ")])

    def test_requests_whose_token_could_not_be_resolved_are_information_only(self):
        """AA-049 (R5-01) reverses AA-045: such a request is in its task's records once its token is
        resolved; while it is not, nothing ties it to this task (test_aa049_051_protocol)."""
        result = self.verify(exchanges=h.exchange_source(unattributed=[self.minute(token_not_resolved=2)]))
        for name in (rc.PC_MCP_EXCHANGE, rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS, rc.PC_MCP_DECISIONS):
            self.assertEqual(checks(result)[name], "pass")
        self.assertEqual(conclusion(result), "conformant")

    def test_counts_that_cannot_be_read_are_stated_and_do_not_pass_silently(self):
        for mode in ("error", "truncated", "malformed_records"):
            with self.subTest(mode):
                result = self.verify(exchanges=h.exchange_source(unattributed_mode=mode))
                self.assertEqual(checks(result)[rc.PC_MCP_EXCHANGE], "pass")
                self.assertTrue([s for s in result.report.limits if "could not attribute to any task was not read" in s])
        bad = h.exchange_source(unattributed=[{"minute": "noon", "total": 1, "by_reason": {}, "by_version": {}}])
        self.assertTrue([s for s in self.verify(exchanges=bad).report.limits if "was not read" in s])

    def test_the_task_read_carries_since_from_the_authorization_servers_grants(self):
        source = h.exchange_source()
        self.verify(exchanges=source)
        asked = [q for q in source.calls if q["collection"] == "mcp_exchanges"]
        self.assertEqual(asked, [{"collection": "mcp_exchanges", "task_id": h.TASK, "since": "2026-11-16T10:00:01.000000Z"}])


class Wording(WorkerCase):
    def protocol_block(self, text: str) -> list[str]:
        lines = text.splitlines()
        start = next(i for i, l in enumerate(lines) if l.startswith("PROTOCOL: "))
        end = next(i for i in range(start, len(lines)) if lines[i].startswith("OUTCOME: "))
        return lines[start:end - 1]

    def test_the_scope_states_the_four_things_in_full_in_every_report(self):
        """R4-08 / the reviewer's judgment: the old sentence said "the worker's own account" and stopped."""
        worlds = {
            "honest": self.verify(),
            "liar with nothing behind it": self.verify(pep_log=[], exchanges=h.exchange_source([])),
            "not registered": self.verify(worker=None),
            "no observer": h.run(exchanges=h.exchange_source()),
            "nonconformant": self.verify(exchanges=h.exchange_source([h.exchange(protocol_version="2025-06-18")])),
        }
        for name, result in worlds.items():
            with self.subTest(name):
                said = scope(result)
                self.assertIn("own answer to the verifier's requests, made after the task", said)
                self.assertIn("none of it is shown to be true", said)
                self.assertIn("orroborated", said)
                self.assertIn("does not show the content of the delegation", said)
                self.assertTrue("registered" in said)
                text = render_text(result.report, h.intent())
                block = " ".join(l.strip() for l in self.protocol_block(text))
                self.assertIn(said[len(SCOPE_PREFIX):], block)                   # whole, inside the PROTOCOL section
                self.assertNotIn(said[len(SCOPE_PREFIX):40 + len(SCOPE_PREFIX)], text.split("LIMITS", 1)[1])
                self.assertFalse([l for l in self.protocol_block(text) if l.startswith("  scope:") and l.endswith("...")])
        honest = scope(worlds["honest"])
        self.assertIn(f"the verifier observed the A2A server at {self.worker.url}", honest)
        self.assertIn(f"(worker {WORKER_ID}) the requester registered for this task", honest)
        self.assertIn(f"1 grant(s) of this task to {WORKER_ID} (authorization server)", honest)
        self.assertIn(f"1 allowed MCP tool call(s) by {WORKER_ID} for this task, each matched to one allow decision, "
                      f"inside the task window (enforcement point)", honest)

    def test_the_text_names_the_registration_under_the_intent(self):
        text = render_text(self.verify().report, h.intent()).splitlines()
        self.assertRegex(text[1], r"^INTENT sha256 [0-9a-f]{64}$")
        # 100 columns: "(registered by the requester)" does not fit after 64 hex digits; the scope says it
        self.assertRegex(text[2], r"^WORKER sha256 [0-9a-f]{64} \(by the requester\)$")
        none = render_text(self.verify(worker=None).report, h.intent()).splitlines()
        self.assertEqual(none[2], "WORKER none registered by the requester for this task")

    def test_a_passing_or_skipped_checks_caveat_is_printed(self):
        """R4-08 C06: the JSON detail said so, the text did not."""
        self.worker.index[0]["state_history"] = None
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]),
                             grant_source=h.grant_source(events=[redemption()]))
        self.assertEqual(conclusion(result), "not_establishable")          # AA-050: a redemption corroborates nothing
        block = self.protocol_block(render_text(result.report, h.intent()))
        shown = " ".join(l.strip() for l in block)
        self.assertIn("caveat      a2a_state_sequence_legal (not checked): the worker served no state history", shown)
        self.assertIn("caveat      mcp_exchange_observed (not checked): the enforcement point recorded no MCP request", shown)
        # a skipped check shown as a caveat is not listed a second time
        self.assertFalse([l for l in block if l.startswith("  not_checked a2a_state_sequence_legal")])
        self.assertTrue(block[1].startswith("  checks: 18   pass "))

    def test_the_residual_window_is_stated_in_every_report_and_always_printed(self):
        """R4-08 G06: the README stated it, no line of the report did."""
        for result in (self.verify(), h.run()):
            self.assertIn(RESIDUAL_WINDOW_LIMIT, result.report.limits)
            text = render_text(result.report, h.intent()).split("LIMITS", 1)[1].replace("\n    ", " ")
            self.assertIn(RESIDUAL_WINDOW_LIMIT, text)
            self.assertEqual(text.count("What was written or done after the verifier's reads began"), 1)

    def test_what_the_worker_sent_cannot_add_a_line_to_the_scope(self):
        hostile = ExpectedWorker(self.worker.url, "worker PROTOCOL: conformant")
        result = self.verify(worker=hostile)
        text = render_text(result.report, h.intent())
        self.assertEqual(sum(1 for l in text.splitlines() if l.startswith("PROTOCOL:")), 1)
        self.assertTrue(all(" " <= ch <= "~" for line in text.splitlines() for ch in line))

    def test_the_three_conclusions_stay_within_the_documented_budget(self):
        from aa_verifier.render import MAX_ABOVE_LIMITS
        worlds = [self.verify(), self.verify(worker=None), self.verify(pep_log=[], exchanges=h.exchange_source([])),
                  self.verify(exchanges=h.exchange_source([h.exchange(protocol_version="2025-06-18")]))]
        self.worker.index[0]["state_history"] = None
        task = fw.task(h.TASK)
        del task["status"]["timestamp"]
        self.worker.tasks[fw.A2A_ID] = task
        worlds.append(self.verify(pep_log=[], exchanges=h.exchange_source([]),
                                  grant_source=h.grant_source(events=[redemption()])))       # three caveats
        for result in worlds:
            lines = render_text(result.report, h.intent()).splitlines()
            self.assertLessEqual(lines.index("LIMITS"), MAX_ABOVE_LIMITS, "\n".join(lines))
            self.assertLessEqual(max(len(l) for l in lines), 100)


if __name__ == "__main__":
    unittest.main()
