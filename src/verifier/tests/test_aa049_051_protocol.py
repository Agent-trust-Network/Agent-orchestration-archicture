"""AA-049, AA-050, AA-051 (review round 5: R5-01, R5-02, R5-03, R5-05, R5-06): the protocol
conclusion against fake sources and a fake worker. The false-acceptance attempt comes first in
every class; the real-stack equivalents are in test_aa049_051_realstack.py.

  * AA-049: what the enforcement point could not attribute to a task is information only.
  * AA-050: `conformant` needs at least one allowed MCP tool call by the registered worker for
    this task, inside the task window, matched one to one to an allow decision, and every write
    the system of record holds for the task accounted for; a failing record kept in a read cut
    short by the task's own volume still fails.
  * AA-051: the worker's URL is compared in one normal form on both sides; a spelling the rule
    cannot equate is refused, naming both URLs, never reported as nonconformant."""
import json
import unittest

import aa_contracts as aa
from aa_verifier import A2AObserver, ExpectedWorker, reason_codes as rc
from aa_verifier.registry import normal_a2a_url

from . import fake_worker as fw
from . import helpers as h
from .test_aa019_protocol import WorkerCase, checks, conclusion, details
from .test_aa046_binding import redemption, scope

WORKER_ID = h.WORKER["principal_id"]
OLD = "2025-06-18"
MCP = (rc.PC_MCP_EXCHANGE, rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS, rc.PC_MCP_DECISIONS)


def minute(**reasons) -> dict:
    return {"minute": "2026-11-16T10:00:00Z", "total": sum(reasons.values()), "by_reason": reasons,
            "by_version": {"(none)": sum(reasons.values())}}


class UnattributedIsInformationOnly(WorkerCase):
    """AA-049 (R5-01): one request without a credential used to switch every task's MCP checks off."""

    def test_fa_unresolved_tokens_in_the_window_do_not_touch_the_tasks_checks(self):
        quiet = self.verify()
        for reasons in ({"token_not_resolved": 1}, {"token_not_resolved": 10_000, "bearer_refused": 10_000},
                        {"introspection_refused": 3, "unknown_token": 2, "no_token": 5}):
            with self.subTest(reasons):
                result = self.verify(exchanges=h.exchange_source(unattributed=[minute(**reasons)]))
                self.assertEqual(conclusion(result), "conformant", details(result))
                self.assertEqual(checks(result), checks(quiet))
                said = [s for s in result.report.limits if s.startswith("The enforcement point saw ")]
                self.assertEqual(len(said), 1)
                self.assertIn("count against no task", said[0])

    def test_fa_counts_that_cannot_be_read_are_stated_not_held_against_the_task(self):
        for mode in ("error", "truncated", "malformed_records"):
            with self.subTest(mode):
                result = self.verify(exchanges=h.exchange_source(unattributed_mode=mode))
                self.assertEqual(conclusion(result), "conformant", details(result))
                said = [s for s in result.report.limits if "could not attribute" in s]
                self.assertEqual(len(said), 1, result.report.limits)
                self.assertIn("not read", said[0])

    def test_the_statement_says_who_cannot_be_named(self):
        result = self.verify(exchanges=h.exchange_source(unattributed=[minute(token_not_resolved=2)]))
        said = [s for s in result.report.limits if s.startswith("The enforcement point saw ")][0]
        self.assertIn("token_not_resolved: 2", said)
        self.assertIn("nothing ties them to this task", said)


class CorroborationNeedsAnAllowedToolCall(WorkerCase):
    """AA-050 (R5-02, R5-06)."""

    def corroborated(self, result):
        return checks(result)[rc.PC_CORROBORATED], details(result)[rc.PC_CORROBORATED]

    def test_fa_a_redemption_alone(self):
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([]),
                             grant_source=h.grant_source(events=[redemption()]))
        got, why = self.corroborated(result)
        self.assertEqual(got, "not_checked", why)
        self.assertIn("no allowed MCP tool call", why)
        self.assertEqual(conclusion(result), "not_establishable")
        self.assertIn("nothing shows the worker taking part", scope(result))

    def test_fa_denied_calls_only(self):
        denied = h.decision(decision="deny", stage="policy", reason_codes=["policy.no_permit"],
                            context={"path": "mcp"})
        result = self.verify(h.source([]), pep_log=[denied], exchanges=h.exchange_source([h.exchange(http_status=200)]))
        self.assertEqual(self.corroborated(result)[0], "not_checked", details(result))
        self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_tools_list_only(self):
        listing = h.exchange(None, method="tools/list", tool=None, mcp_name_header=False)
        result = self.verify(h.source([]), pep_log=[], exchanges=h.exchange_source([listing]))
        self.assertEqual(self.corroborated(result)[0], "not_checked", details(result))
        self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_refused_writes_at_the_direct_door_only(self):
        """R5-02 A04 (round 4's C16)."""
        door = [h.decision(f"dec-door-{i}", decision="deny", stage="token_validation", reason_codes=["token.unknown"],
                           context={"path": "erp"}) for i in range(5)]
        result = self.verify(h.source([]), pep_log=door, exchanges=h.exchange_source([]))
        self.assertEqual(self.corroborated(result)[0], "not_checked", details(result))
        self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_an_allowed_call_that_no_exchange_matches_one_to_one(self):
        twice = [h.exchange(seq=1), h.exchange(seq=2, oid="obs-second")]          # one decision, two exchanges
        result = self.verify(exchanges=h.exchange_source(twice))
        self.assertNotEqual(conclusion(result), "conformant")

    def test_fa_every_record_lies_before_the_task_window(self):
        """R5-06 A08: an earlier run of the same task id."""
        early = h.decision(at=h.T_BEFORE)
        result = self.verify(pep_log=[early], exchanges=h.exchange_source([h.exchange(at=h.T_BEFORE)]))
        got, why = self.corroborated(result)
        self.assertEqual(got, "not_checked", why)
        self.assertIn("outside the task window", why)
        self.assertNotEqual(conclusion(result), "conformant")

    def test_fa_a_write_in_the_system_of_record_that_no_allowed_call_accounts_for(self):
        extra = h.record(po_id="PO-000002", total_minor=1000)
        result = self.verify(h.source([h.record(), extra]))
        got, why = self.corroborated(result)
        self.assertEqual(got, "fail", why)
        self.assertIn("system of record", why)
        self.assertEqual(conclusion(result), "nonconformant")

    def test_writes_that_cannot_be_read_block(self):
        result = self.verify(h.source(mode="error"))
        got, why = self.corroborated(result)
        self.assertEqual(got, "not_checked", why)
        self.assertIn("system of record", why)
        self.assertEqual(conclusion(result), "not_establishable")

    def test_the_honest_world_passes_and_says_what_corroborates(self):
        result = self.verify()
        got, why = self.corroborated(result)
        self.assertEqual(got, "pass", why)
        self.assertIn("1 allowed MCP tool call(s)", why)
        self.assertEqual(conclusion(result), "conformant")
        self.assertIn(f"1 allowed MCP tool call(s) by {WORKER_ID}", scope(result))
        self.assertNotIn("redemption", scope(result))


class OwnOverflowKeepsFailures(WorkerCase):
    """AA-050 (R5-03): a worker's own flood made its read incomplete and the failing record vanished."""

    def capped(self, rows):
        return h.exchange_source(rows, mode="task_cap")

    def test_fa_a_kept_failing_record_still_fails(self):
        old = h.exchange(None, method="tools/list", tool=None, protocol_version=OLD, seq=2)
        result = self.verify(exchanges=self.capped([h.exchange(seq=1), old]))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "fail", details(result))
        self.assertEqual(conclusion(result), "nonconformant")

    def test_fa_another_principal_in_the_kept_records_still_fails(self):
        stray = h.exchange(None, method="tools/list", tool=None, principal_id=h.COORD["principal_id"], seq=2)
        result = self.verify(exchanges=self.capped([h.exchange(seq=1), stray]))
        self.assertEqual(checks(result)[rc.PC_ACTIVITY_BY_WORKER], "fail", details(result))
        self.assertEqual(conclusion(result), "nonconformant")

    def test_passing_records_of_an_incomplete_read_do_not_pass(self):
        result = self.verify(exchanges=self.capped([h.exchange()]))
        for name in MCP:
            self.assertNotEqual(checks(result)[name], "pass", name)
        self.assertIn("not kept", details(result)[rc.PC_MCP_VERSION])
        self.assertEqual(conclusion(result), "not_establishable")

    def test_other_incomplete_reads_are_still_not_used_at_all(self):
        old = h.exchange(None, method="tools/list", tool=None, protocol_version=OLD, seq=2)
        result = self.verify(exchanges=h.exchange_source([h.exchange(seq=1), old], mode="truncated"))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")


SAME = [  # the reviewer's 13 spellings of one server (docs/review/scripts-05/r5_a2_urls.py), registered vs observed
    ("http://127.0.0.1:8080", "http://127.0.0.1:8080/", True),
    ("http://127.0.0.1:8080/", "http://127.0.0.1:8080", True),
    ("http://LOCALHOST:8080", "http://localhost:8080", True),
    ("http://localhost:8080", "http://LOCALHOST:8080", True),
    ("http://127.0.0.1", "http://127.0.0.1:80", True),
    ("http://127.0.0.1:80", "http://127.0.0.1", True),
    ("http://127.0.0.1:080", "http://127.0.0.1:80", True),
    ("HTTP://127.0.0.1:8080", "http://127.0.0.1:8080", True),
    ("http://[::1]:8080", "http://[::1]:8080", True),
    ("http://[0:0:0:0:0:0:0:1]:8080", "http://[::1]:8080", True),
    ("http://localhost:8080", "http://127.0.0.1:8080", False),       # decision: names are not resolved
    ("http://127.0.0.1:8080/a2a", "http://127.0.0.1:8080", False),   # a path is part of the registration
    ("http://127.0.0.1:8080/" + "w" * 300, "http://127.0.0.1:8080", False),
]
DIFFERENT = [
    ("http://127.0.0.1:8080", "http://127.0.0.1:8081"), ("http://127.0.0.1:8080", "https://127.0.0.1:8080"),
    ("http://127.0.0.2:8080", "http://127.0.0.1:8080"), ("http://127.0.0.1:8080/..", "http://127.0.0.1:8080"),
    ("http://127.0.0.1:8080/%2e%2e", "http://127.0.0.1:8080"), ("http://127.0.0.1.:8080", "http://127.0.0.1:8080"),
    ("http://[::2]:8080", "http://[::1]:8080"),
]


class OneUrlRule(WorkerCase):
    """AA-051 (R5-05)."""

    def test_the_reviewers_13_spellings(self):
        for reg, ob, same in SAME:
            with self.subTest(reg=reg[:40], ob=ob):
                self.assertEqual(normal_a2a_url(reg) == A2AObserver(ob, "tok").base_url, same)

    def test_fa_different_servers_never_compare_equal(self):
        for reg, ob in DIFFERENT:
            with self.subTest(reg=reg, ob=ob):
                self.assertNotEqual(normal_a2a_url(reg), A2AObserver(ob, "tok").base_url)

    def test_the_observer_says_which_server_it_is_in_the_registrys_form(self):
        self.assertEqual(A2AObserver("http://LOCALHOST", "tok").base_url, "http://localhost:80")
        self.assertEqual(A2AObserver("http://[::1]:9/", "tok").base_url, "http://[::1]:9")
        self.assertEqual(ExpectedWorker("http://[0:0::1]:9", "w").a2a_url, "http://[::1]:9")

    def test_fa_a_spelling_the_rule_cannot_equate_is_refused_naming_both(self):
        port = self.worker.url.rsplit(":", 1)[1]
        result = self.verify(worker=ExpectedWorker(f"http://localhost:{port}", WORKER_ID))
        why = details(result)[rc.PC_WORKER_REGISTERED]
        self.assertEqual(checks(result)[rc.PC_WORKER_REGISTERED], "not_checked")
        self.assertIn(f"http://localhost:{port}", why)
        self.assertIn(f"http://127.0.0.1:{port}", why)
        self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_honest_worker_observed_as_localhost_is_never_nonconformant(self):
        """R5-05 H06: registered and observed as localhost, the card announces 127.0.0.1."""
        port = self.worker.url.rsplit(":", 1)[1]
        url = f"http://localhost:{port}"
        result = self.verify(observer=A2AObserver(url, fw.OBSERVER_TOKEN, timeout_s=2.0),
                             worker=ExpectedWorker(url, WORKER_ID))
        self.assertNotEqual(conclusion(result), "nonconformant", details(result))
        self.assertEqual(checks(result)[rc.PC_CARD], "not_checked", details(result))
        self.assertIn(f"http://127.0.0.1:{port}", details(result)[rc.PC_CARD])
        self.assertIn(url, details(result)[rc.PC_CARD])

    def test_fa_a_card_that_points_to_another_port_still_fails(self):
        self.worker.interface_url = "http://127.0.0.1:9"
        self.assertEqual(checks(self.verify())[rc.PC_CARD], "fail")
        self.worker.interface_url = "http://localhost:9"
        self.assertEqual(checks(self.verify())[rc.PC_CARD], "fail")


class TaskHeldBeforeARestart(WorkerCase):
    """AA-051 (R5-04): the worker says it held the task id before it restarted."""

    def test_the_report_says_restart_not_absent(self):
        self.worker.lookup_raw = json.dumps({"records": [], "complete": True, "as_of": fw.AS_OF, "evicted": [
            {"task_id": h.TASK, "a2a_task_id": fw.A2A_ID, "evicted_at": "2026-11-16T11:00:09.000Z",
             "reason": "unknown_before_restart"}]}).encode()
        result = self.verify()
        why = details(result)[rc.PC_TASK_FOUND]
        self.assertEqual(checks(result)[rc.PC_TASK_FOUND], "not_checked")
        self.assertIn("before it restarted", why)
        self.assertEqual(conclusion(result), "not_establishable")


if __name__ == "__main__":
    unittest.main()
