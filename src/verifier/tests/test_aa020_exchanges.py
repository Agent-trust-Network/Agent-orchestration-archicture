"""AA-020: MCP exchange observations recorded by the enforcement point, read by the verifier
itself (`HttpObservationSource`), and the protocol checks that rest on them."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import aa_contracts as aa
from aa_verifier import HttpObservationSource, reason_codes as rc
from aa_verifier.sources import MCP_EXCHANGES_COLLECTION

from . import fake_worker as fw
from . import helpers as h
from .test_aa019_protocol import WorkerCase, checks, conclusion, details

TOKEN = "exchange-audit-token-0001"
MCP_CHECKS = (rc.PC_MCP_EXCHANGE, rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS, rc.PC_MCP_DECISIONS)
QUERY = {"collection": MCP_EXCHANGES_COLLECTION, "task_id": h.TASK}


class StubExchanges:
    """The enforcement point's audit listener for exchanges, written from its HTTP contract."""

    def __init__(self, records, *, behaviour="ok"):
        self.records, self.behaviour, self.requests = list(records), behaviour, []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(url.query).items()}
                stub.requests.append({"path": url.path, "query": q})
                status, body = stub.answer(url.path, q, self.headers.get("Authorization"))
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def answer(self, path, q, authorization):
        if authorization != "Bearer " + TOKEN:
            return 401, {"error": "invalid_audit_token"}
        if path != "/audit/mcp-exchanges":
            return 404, {"error": "not_found"}
        b = self.behaviour
        rows = [r for r in self.records if b == "ignores_filter" or "task_id" not in q or r["task_id"] == q["task_id"]]
        start, limit = int(q.get("cursor", 0)), int(q.get("limit", 100))
        page, more = rows[start:start + limit], start + limit < len(rows)
        body = {"records": page, "complete": not more, "next_cursor": str(start + limit) if more else None,
                "as_of": h.T_AS_OF}
        if b == "dropped":
            body.update(complete=False, next_cursor=None, dropped=3)
        elif b == "not_json":
            return 200, b"<html>"
        elif b == "no_as_of":
            del body["as_of"]
        elif b == "cursor_loop":
            body.update(complete=False, next_cursor="0")
        elif b == "500":
            return 500, {"error": "boom"}
        return 200, body

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()


def source(stub, **kw):
    return HttpObservationSource(h.PEP_EXCHANGES, stub.url, kw.pop("token", TOKEN), pep_id=h.PEP, **kw)


class HttpObservationSourceTests(unittest.TestCase):
    def test_reads_every_page_with_the_verifiers_credential(self):
        rows = [h.exchange(f"dec-{i}", seq=i) for i in range(5)] + [h.exchange("dec-x", task_id="task-other")]
        with StubExchanges(rows) as stub:
            got = source(stub, page_limit=2).fetch(dict(QUERY))
            self.assertIs(got.complete, True, got.error)
            self.assertEqual([r["data"]["decision_id"] for r in got.records], [f"dec-{i}" for i in range(5)])
            self.assertEqual(got.as_of, h.T_AS_OF)
            self.assertEqual(len(stub.requests), 3)
            self.assertTrue(all(r["query"]["task_id"] == h.TASK for r in stub.requests))
            everything = source(stub).fetch({"collection": MCP_EXCHANGES_COLLECTION})     # unattributed ones too
            self.assertEqual(len(everything.records), 6)

    def test_class_and_identity(self):
        with StubExchanges([]) as stub:
            src = source(stub)
            self.assertIs(src.source_class, aa.EvidenceSourceClass.ENFORCEMENT_POINT)
            self.assertEqual((src.source_id, src.pep_id), (h.PEP_EXCHANGES, h.PEP))

    def test_failures_are_incomplete_reads_never_exceptions_never_empty_successes(self):
        cases = {"dropped": "truncated", "not_json": "not valid JSON", "no_as_of": "missing key as_of",
                 "cursor_loop": "cursor repeated", "500": "HTTP 500", "ignores_filter": "does not match the requested task_id"}
        rows = [h.exchange("dec-1"), h.exchange("dec-2", task_id="task-other")]
        for behaviour, text in cases.items():
            with self.subTest(behaviour), StubExchanges(rows, behaviour=behaviour) as stub:
                got = source(stub).fetch(dict(QUERY))
                self.assertIs(got.complete, False)
                self.assertIn(text, got.error)
        with StubExchanges(rows) as stub:
            got = source(stub, token="some-other-credential-01").fetch(dict(QUERY))
            self.assertEqual((got.complete, got.error), (False, "page 1: HTTP 401"))
            self.assertNotIn("some-other-credential-01", repr(got))
            self.assertIs(source(stub).fetch({"collection": "decisions", "task_id": h.TASK}).complete, False)
            self.assertIs(source(stub, max_response_bytes=50).fetch(dict(QUERY)).complete, False)
        with StubExchanges([dict(h.exchange(), kind="a2a_task_state")]) as stub:
            self.assertIn("not an mcp_exchange", source(stub).fetch(dict(QUERY)).error)
        with StubExchanges([dict(h.exchange(), source_class="self_reported")]) as stub:
            self.assertIn("not an mcp_exchange", source(stub).fetch(dict(QUERY)).error)

    def test_dropped_entries_are_a_truncated_read(self):
        with StubExchanges([h.exchange()], behaviour="dropped") as stub:
            got = source(stub).fetch(dict(QUERY))
            self.assertEqual((got.complete, got.truncated), (False, True))

    def test_loopback_and_credential_rules(self):
        with self.assertRaises(ValueError):
            HttpObservationSource("x", "http://example.com", TOKEN, pep_id=h.PEP)
        with self.assertRaises(ValueError):
            HttpObservationSource("x", "http://127.0.0.1:1", "", pep_id=h.PEP)
        with self.assertRaises(ValueError):
            HttpObservationSource("x", "http://127.0.0.1:1", TOKEN, pep_id="")


class McpCheckTests(WorkerCase):
    """The A2A side is honest throughout (fake worker); only the enforcement point's records vary."""

    def mcp(self, exchanges, pep_log=None, **kw):
        result = self.verify(exchanges=h.exchange_source(exchanges, **kw), pep_log=pep_log)
        h.assert_valid_report(self, result)
        return result

    def test_matching_exchange_and_decision_pass(self):
        result = self.mcp([h.exchange("dec-0001")], pep_log=[h.decision("dec-0001")])
        self.assertEqual({k: checks(result)[k] for k in MCP_CHECKS}, dict.fromkeys(MCP_CHECKS, "pass"), details(result))
        self.assertEqual(conclusion(result), "conformant")
        ev = [e for e in result.evidence if e.source_id == h.PEP_EXCHANGES
              and e.retrieval.query.get("collection") == "mcp_exchanges"]
        self.assertEqual(len(ev), 1)                                       # the read is in the evidence, with its class
        self.assertEqual(ev[0].source_class.value, "enforcement_point")
        # AA-045: the engine passes the earliest not_before of the task's grants as `since`
        self.assertEqual(ev[0].retrieval.query, dict(QUERY, since="2026-11-16T10:00:01.000000Z"))

    def test_exchanges_without_a_tool_call_need_no_decision(self):
        rows = [h.exchange(None, method="server/discover", tool=None, mcp_name_header=False, seq=1),
                h.exchange(None, method="tools/list", tool=None, mcp_name_header=False, seq=2),
                h.exchange("dec-0001", seq=3)]
        self.assertEqual(conclusion(self.mcp(rows)), "conformant")

    def test_version_other_than_expected_fails(self):
        result = self.mcp([h.exchange(protocol_version="2025-11-25")])
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "fail")
        self.assertEqual(conclusion(result), "nonconformant")
        result = self.mcp([h.exchange(protocol_version=None)])
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "fail")
        result = self.verify(exchanges=h.exchange_source([h.exchange(protocol_version="2025-11-25")]),
                             config=h.config(expected_mcp_version="2025-11-25"))
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "pass")

    def test_tool_call_without_the_routing_headers_fails(self):
        for missing in ("mcp_method_header", "mcp_name_header"):
            with self.subTest(missing):
                result = self.mcp([h.exchange(**{missing: False})])
                self.assertEqual(checks(result)[rc.PC_MCP_HEADERS], "fail")
                self.assertEqual(conclusion(result), "nonconformant")
        refused = h.exchange(None, http_status=400, mcp_method_header=False, seq=2, task_attribution="token_fingerprint")
        result = self.mcp([h.exchange(), refused])
        self.assertEqual(checks(result)[rc.PC_MCP_HEADERS], "fail")
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "pass")      # refused before any decision could exist

    def test_decision_without_an_exchange_fails(self):
        result = self.mcp([h.exchange("dec-0001")], pep_log=[h.decision("dec-0001"), h.decision("dec-0002")])
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "fail")
        self.assertIn("dec-0002", details(result)[rc.PC_MCP_DECISIONS])
        self.assertEqual(conclusion(result), "nonconformant")

    def test_allow_made_at_another_door_has_no_exchange_and_fails(self):
        direct = h.decision("dec-0002", context={"path": "erp_direct"})
        result = self.mcp([h.exchange("dec-0001")], pep_log=[h.decision("dec-0001"), direct])
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "fail")

    def test_denial_at_another_door_needs_no_exchange(self):
        denied = h.decision("dec-0002", decision="deny", reason_codes=["policy.no_permit"], context={"path": "erp_direct"})
        result = self.mcp([h.exchange("dec-0001")], pep_log=[h.decision("dec-0001"), denied])
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "pass")

    def test_tool_call_exchange_without_a_decision_fails(self):
        for rows in ([h.exchange("dec-0001"), h.exchange("dec-unknown", seq=2)],
                     [h.exchange("dec-0001"), h.exchange(None, seq=2)],
                     [h.exchange("dec-0001"), h.exchange("dec-0001", seq=2)]):        # one decision, two exchanges
            result = self.mcp(rows)
            self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "fail", details(result))
            self.assertEqual(conclusion(result), "nonconformant")

    def test_decisions_but_no_exchange_at_all_fails(self):
        result = self.mcp([])
        self.assertEqual((checks(result)[rc.PC_MCP_EXCHANGE], checks(result)[rc.PC_MCP_DECISIONS]), ("fail", "fail"))

    def test_no_exchange_and_no_decision_does_not_apply(self):
        """A worker that called nothing: the read is whole and empty, and so is the decision log.
        AA-046 reverses the earlier ruling: the MCP checks still do not apply, but nothing the worker
        does not control shows it taking part, so the conclusion is no longer `conformant`."""
        # AA-050: and the system of record holds nothing for the task (a write there with no decision
        # would be a write outside the enforcement point: test_aa049_051_protocol)
        result = self.verify(h.source([]), exchanges=h.exchange_source([]), pep_log=[])
        for name in MCP_CHECKS:
            self.assertEqual(checks(result)[name], "not_checked")
            self.assertIn("does not apply", details(result)[name])
        self.assertEqual(checks(result)[rc.PC_CORROBORATED], "not_checked")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_incomplete_read_is_not_checked_and_not_establishable(self):
        for mode in ("incomplete", "truncated", "error", "raises", "malformed_none"):
            with self.subTest(mode):
                result = self.mcp([h.exchange()], mode=mode)
                self.assertEqual({checks(result)[k] for k in MCP_CHECKS}, {"not_checked"})
                self.assertEqual(conclusion(result), "not_establishable")

    def test_fa_exchange_of_another_task_or_class_is_not_used(self):
        for row in (h.exchange(task_id="task-other"), dict(h.exchange(), source_class="self_reported"),
                    dict(h.exchange(), kind="agent_claim")):
            result = self.mcp([row], honest_filter=False)
            self.assertEqual({checks(result)[k] for k in MCP_CHECKS}, {"not_checked"}, row)
            self.assertEqual(conclusion(result), "not_establishable")

    def test_read_older_than_the_start_of_collection_is_not_used(self):
        result = self.mcp([h.exchange()], as_of=h.ts(9))                  # before completed_at (ts 10)
        self.assertEqual({checks(result)[k] for k in MCP_CHECKS}, {"not_checked"})

    def test_source_not_configured(self):
        result = self.verify(exchanges=None)
        for name in MCP_CHECKS:
            self.assertEqual(checks(result)[name], "not_checked")
            self.assertIn("no MCP exchange source is configured", details(result)[name])
        self.assertEqual(conclusion(result), "not_establishable")

    def test_decision_log_not_whole_blocks_the_match_only(self):
        result = self.verify(exchanges=h.exchange_source(), decision_source=h.decision_source(mode="incomplete"))
        self.assertEqual(checks(result)[rc.PC_MCP_DECISIONS], "not_checked")
        self.assertEqual(checks(result)[rc.PC_MCP_VERSION], "pass")
        self.assertEqual(conclusion(result), "not_establishable")

    def test_exchange_source_must_be_the_expected_enforcement_point(self):
        with self.assertRaises(ValueError):
            h.engine(exchanges=h.exchange_source(pep_id="another-pep"))


if __name__ == "__main__":
    unittest.main()
