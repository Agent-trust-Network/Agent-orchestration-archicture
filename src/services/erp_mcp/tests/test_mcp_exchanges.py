"""AA-020: the enforcement point records one `mcp_exchange` observation per MCP request it serves
and serves them read-only on the audit listener.

Driven like the other enforcement tests: a real MCP client (or a raw HTTP request, where the
client would not send what the test needs) against the running server; the records are read
through `GET /audit/mcp-exchanges` with the verifier's credential."""
import http.client
import json
from urllib.parse import urlencode

import aa_contracts as aa

from services.erp_mcp.tests.helpers import MCP_VERSION, PepCase, create_args, http_call, mcp_call, mcp_session

PATH = "/audit/mcp-exchanges"


META = {"io.modelcontextprotocol/protocolVersion": MCP_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "raw-test-client", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {}}


def raw_mcp(url: str, body: dict, headers: dict[str, str]) -> int:
    """One POST to the MCP endpoint with exactly these headers (plus Host, Content-Type, Accept)."""
    host, port = url.split("://", 1)[1].split("/", 1)[0].split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=15)
    try:
        conn.request("POST", "/mcp", body=json.dumps(body).encode(),
                     headers=dict({"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                                  **headers))
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def wait_for(want, timeout: float = 5.0) -> None:
    """A record is written after its answer has gone out."""
    import time
    deadline = time.monotonic() + timeout
    while not want():
        if time.monotonic() > deadline:
            raise AssertionError("the exchange log did not settle")
        time.sleep(0.01)


def tool_call_body(tool: str, args: dict) -> dict:
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args,
                       "_meta": META}}


class ExchangeCase(PepCase):
    def read(self, **query):
        status, out = http_call(self.tb.decision_audit_url, "GET", PATH + ("?" + urlencode(query) if query else ""),
                                self.tb.decision_audit_token)
        self.assertEqual(status, 200, out)
        self.assertEqual(set(out), {"records", "complete", "next_cursor", "as_of"} | ({"task"} if "task_id" in query else {"dropped"}))
        for rec in out["records"]:
            obs = aa.ExecutionObservation.from_dict(rec)                  # the shared contract, unchanged
            aa.validate(rec, "ExecutionObservation")
            self.assertEqual((obs.kind.value, obs.source_class.value), ("mcp_exchange", "enforcement_point"))
        return out

    def exchanges(self, **query) -> list:
        return self.read(**query)["records"]


class ExchangeRecords(ExchangeCase):
    def test_tool_call_leaves_one_exchange_linked_to_its_decision(self):
        _, grant, token = self.worker()
        out = mcp_session(self.tb.mcp_url, token, [("po_create", create_args())])
        decision_id = out[1].structured_content["decision_id"]
        calls = [e for e in self.exchanges(task_id="task-1") if e["data"]["method"] == "tools/call"]
        self.assertEqual(len(calls), 1)
        e = calls[0]
        self.assertEqual(e["task_id"], "task-1")
        d = e["data"]
        self.assertEqual({k: d[k] for k in ("pep_id", "http_method", "http_status", "protocol_version", "method", "tool",
                                            "mcp_method_header", "mcp_name_header", "bearer_presented", "decision_id",
                                            "grant_id", "task_known", "task_attribution")},
                         {"pep_id": "erp-mcp", "http_method": "POST", "http_status": 200, "protocol_version": MCP_VERSION,
                          "method": "tools/call", "tool": "po_create", "mcp_method_header": True, "mcp_name_header": True,
                          "bearer_presented": True, "decision_id": decision_id, "grant_id": grant["grant_id"],
                          "task_known": True, "task_attribution": "grant"})
        self.assertEqual(d["token_fp"], self.decision(decision_id)["context"]["token_fp"])
        self.assertRegex(d["token_fp"], r"^[0-9a-f]{8}$")

    def test_every_decision_made_through_mcp_has_exactly_one_exchange(self):
        _, _, token = self.worker(max_calls=2)
        out = mcp_session(self.tb.mcp_url, token, [("po_create", create_args()),
                                                   ("po_create", create_args(key="k-2", vendor="V-999")),
                                                   ("po_get", {"po_id": "PO-000001"}),
                                                   ("po_get", {"po_id": "PO-000001"})])
        ids = [r.structured_content["decision_id"] for r in out[1:]]
        linked = [e["data"]["decision_id"] for e in self.exchanges(task_id="task-1") if e["data"]["method"] == "tools/call"]
        self.assertEqual(sorted(linked), sorted(ids))
        self.assertEqual(sorted(d["decision_id"] for d in self.decisions(task_id="task-1")), sorted(ids))

    def test_call_with_no_token_leaves_an_exchange(self):
        result = mcp_call(self.tb.mcp_url, None, "po_create", create_args())
        dec = self.assert_denied(result, "token_validation", "token.missing")
        calls = [e for e in self.exchanges() if e["data"]["method"] == "tools/call"]
        self.assertEqual(len(calls), 1)
        d = calls[0]["data"]
        self.assertEqual((d["bearer_presented"], d["token_fp"], d["task_known"], d["task_attribution"], d["grant_id"]),
                         (False, None, False, None, None))
        self.assertEqual((calls[0]["task_id"], d["decision_id"], d["tool"]), ("", dec["decision_id"], "po_create"))
        self.assertEqual(self.exchanges(task_id="task-1"), [])            # not attributed to any task

    def test_unknown_token_leaves_an_exchange_with_a_fingerprint_only(self):
        token = "not-a-token-the-server-knows-0001"
        mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-000001"})
        d = [e for e in self.exchanges() if e["data"]["method"] == "tools/call"][0]["data"]
        self.assertEqual((d["bearer_presented"], d["task_known"]), (True, False))
        self.assertRegex(d["token_fp"], r"^[0-9a-f]{8}$")

    def test_tokens_never_reach_the_exchange_log(self):
        _, _, token = self.worker()
        mcp_session(self.tb.mcp_url, token, [("po_create", create_args()), ("po_get", {"po_id": "PO-000001"})])
        mcp_call(self.tb.mcp_url, "another-secret-bearer-value-0002", "po_get", {"po_id": "PO-000001"})
        dumped = json.dumps(self.read())
        self.assertNotIn(token, dumped)
        self.assertNotIn("another-secret-bearer-value-0002", dumped)
        self.assertNotIn("idempotency", dumped)                           # no arguments either

    def test_request_refused_for_missing_routing_headers_is_recorded_and_attributed_by_fingerprint(self):
        _, grant, token = self.worker()
        mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-000001"})          # the token becomes known
        status = raw_mcp(self.tb.mcp_url, tool_call_body("po_create", create_args()),
                         {"Authorization": "Bearer " + token, "MCP-Protocol-Version": MCP_VERSION})
        self.assertEqual(status, 400)
        refused = [e for e in self.exchanges(task_id="task-1") if e["data"]["http_status"] == 400]
        self.assertEqual(len(refused), 1)
        d = refused[0]["data"]
        self.assertEqual({k: d[k] for k in ("method", "tool", "mcp_method_header", "mcp_name_header", "decision_id",
                                            "task_attribution", "grant_id", "bearer_presented")},
                         {"method": "tools/call", "tool": "po_create", "mcp_method_header": False, "mcp_name_header": False,
                          "decision_id": None, "task_attribution": "token_fingerprint", "grant_id": grant["grant_id"],
                          "bearer_presented": True})
        self.assertEqual(len(self.orders()), 0)

    def test_requests_before_the_first_tool_call_are_attributed_when_they_are_recorded(self):
        """Since AA-045 the enforcement point asks the authorization server whose token it is when
        it writes the record; it no longer waits for a tool call to make the token known."""
        _, _, token = self.worker()
        status = raw_mcp(self.tb.mcp_url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}},
                         {"Authorization": "Bearer " + token, "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list"})
        self.assertEqual(status, 200)
        wait_for(lambda: len(self.exchanges(task_id="task-1")) == 1)
        mcp_call(self.tb.mcp_url, token, "po_get", {"po_id": "PO-000001"})
        wait_for(lambda: len(self.exchanges(task_id="task-1")) == 2)
        methods = [(e["data"]["method"], e["data"]["task_attribution"]) for e in self.exchanges(task_id="task-1")]
        self.assertEqual(methods, [("tools/list", "introspection"), ("tools/call", "grant")])

    def test_unparseable_and_oversized_bodies_are_recorded_without_content(self):
        host, port = self.tb.mcp_url.split("://", 1)[1].split("/", 1)[0].split(":")
        for raw in (b"{not json", b'{"jsonrpc":"2.0","id":1,"method":"' + b"x" * 300_000 + b'"}'):
            conn = http.client.HTTPConnection(host, int(port), timeout=15)
            conn.request("POST", "/mcp", body=raw, headers={"Content-Type": "application/json",
                                                           "Accept": "application/json, text/event-stream"})
            conn.getresponse().read()
            conn.close()
        got = self.exchanges()
        self.assertEqual(len(got), 2)
        for e in got:
            self.assertLess(len(json.dumps(e)), 2000)
            self.assertIsNone(e["data"]["decision_id"])


class ExchangeAudit(ExchangeCase):
    def test_credential_method_and_query_rules(self):
        url = self.tb.decision_audit_url
        self.assertEqual(http_call(url, "GET", PATH)[0], 401)
        self.assertEqual(http_call(url, "GET", PATH, "a-wrong-credential-000001")[0], 401)
        _, _, worker_token = self.worker()
        self.assertEqual(http_call(url, "GET", PATH, worker_token)[0], 401)
        ok = self.tb.decision_audit_token
        self.assertEqual(http_call(url, "POST", PATH, ok, body={})[0], 405)
        self.assertEqual(http_call(url, "DELETE", PATH, ok)[0], 405)
        for bad in ("?grant_id=g", "?task_id=a&task_id=b", "?limit=0", "?limit=9999", "?cursor=zzz", "?nonsense=1"):
            self.assertEqual(http_call(url, "GET", PATH + bad, ok)[0], 400, bad)
        self.assertEqual(http_call(url, "GET", "/audit/decisions", ok)[0], 200)   # the decision log is still there

    def test_pagination_by_cursor(self):
        _, _, token = self.worker()
        mcp_session(self.tb.mcp_url, token, [("po_get", {"po_id": "PO-1"})] * 3)
        whole = self.exchanges(task_id="task-1")
        self.assertEqual(len(whole), 3)
        seen, cursor, pages = [], None, 0
        while True:
            page = self.read(task_id="task-1", limit="2", **({"cursor": cursor} if cursor else {}))
            seen += page["records"]
            pages += 1
            if page["complete"]:
                self.assertIsNone(page["next_cursor"])
                break
            cursor = page["next_cursor"]
        self.assertEqual((pages, seen), (2, whole))
        self.assertEqual([e["data"]["seq"] for e in whole], sorted(e["data"]["seq"] for e in whole))


class ExchangeBound(ExchangeCase):
    """The bounds since AA-045 are per task and per kind of traffic: test_aa045_exchange_store.py.
    Here: the read of everything says so when something is not among what it returns."""
    testbed_options = {"exchange_limits": {"per_task_cap": 3}}

    def test_the_whole_log_read_says_incomplete_once_anything_is_missing(self):
        _, _, token = self.worker()
        mcp_session(self.tb.mcp_url, token, [("po_get", {"po_id": "PO-1"})] * 2)
        before = self.read()
        self.assertEqual((before["complete"], before["dropped"], len(before["records"])), (True, 0, 2))
        mcp_session(self.tb.mcp_url, token, [("po_get", {"po_id": "PO-1"})] * 3)
        after = self.read()
        self.assertEqual((after["complete"], after["next_cursor"], after["dropped"], len(after["records"])),
                         (False, None, 2, 3))
        self.assertEqual(self.read(task_id="task-1")["complete"], False)
