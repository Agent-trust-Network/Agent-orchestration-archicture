"""AA-041 (review R3-03): the same text rules on both doors of the enforcement point.

Door 1 is the MCP endpoint (`po_create` through a real MCP client, and one raw JSON-RPC POST for
the string the Python client cannot encode). Door 2 is the ERP write API with a worker token.
Each refusal is a logged deny decision (`args.invalid`), and no order exists afterwards.
Written before the rules were wired in."""
import json
import unittest
import urllib.error
import urllib.request

from services.erp_mcp import args
from services.erp_mcp.tests.helpers import PepCase, create_args, http_call, mcp_call

LONE = "\ud800"

#: (label, where it goes, the value)
BAD = [
    ("control character in sku", "sku", "SKU\x00-1"),
    ("newline in sku", "sku", "SKU-1\nSKU-2"),
    ("ANSI escape in sku", "sku", "\x1b[2JSKU"),
    ("C1 control in sku", "sku", "SKU\x85"),
    ("space in sku", "sku", "SKU 1"),
    ("non-ASCII sku", "sku", "SKÜ-1"),
    ("sku over 64", "sku", "S" * 65),
    ("sku over 256", "sku", "S" * 300),
    ("vendor with trailing space", "vendor_id", "V-100 "),
    ("vendor with a control character", "vendor_id", "V-\x00100"),
    ("idempotency key with a slash", "idempotency_key", "k/1"),
    ("idempotency key with a newline", "idempotency_key", "k\n1"),
    ("currency with a trailing newline", "currency", "USD\n"),
]


def mcp_args(where, value):
    a = create_args("k-bad")
    if where == "sku":
        a["lines"] = [{"sku": value, "qty": 3, "unit_minor": 15000}]
    else:
        a[where] = value
    return a


def erp_body(where, value):
    b = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-bad",
         "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]}
    if where == "sku":
        b["lines"][0]["sku"] = value
    else:
        b[where] = value
    return b


class ParseRules(unittest.TestCase):
    """The enforcement point's argument validation itself, including the string no MCP client sends."""

    def refused(self, tool, arguments):
        with self.assertRaises(args.ArgsProblem) as caught:
            args.parse(tool, arguments)
        self.assertEqual(caught.exception.code, "args.invalid")
        return caught.exception.detail

    def test_lone_surrogates(self):
        for where in ("sku", "vendor_id", "idempotency_key", "currency"):
            with self.subTest(where=where):
                detail = self.refused("po_create", mcp_args(where, "A" + LONE))
                self.assertNotIn(LONE, detail)
        for tool in ("po_submit", "po_cancel", "po_get"):
            self.refused(tool, {"po_id": "PO-1" + LONE})

    def test_every_bad_value(self):
        for label, where, value in BAD:
            with self.subTest(case=label):
                self.refused("po_create", mcp_args(where, value))

    def test_po_id_with_a_trailing_newline(self):
        for tool in ("po_submit", "po_cancel", "po_get"):
            self.refused(tool, {"po_id": "PO-000001\n"})

    def test_good_arguments_still_parse(self):
        got = args.parse("po_create", create_args("aa-po-" + "0" * 64))
        self.assertEqual(got["total_minor"], 45000)
        self.assertEqual(args.parse("po_get", {"po_id": "PO-000001"}), {"po_id": "PO-000001"})

    def test_the_published_schemas_carry_the_same_patterns(self):
        from services.sor_erp import textrules
        props = args.INPUT_SCHEMAS["po_create"]["properties"]
        self.assertEqual(props["vendor_id"]["pattern"], "^" + textrules.VENDOR_ID.pattern + "$")
        self.assertEqual(props["idempotency_key"]["pattern"], "^" + textrules.IDEMPOTENCY_KEY.pattern + "$")
        self.assertEqual(props["lines"]["items"]["properties"]["sku"]["pattern"], "^" + textrules.SKU.pattern + "$")


class BothDoors(PepCase):
    def erp(self, body=None, raw=None, token=None):
        return http_call(self.tb.erp_write_url, "POST", "/purchase-orders", token, body, raw)

    def erp_denials(self):
        return http_call(self.tb.erp_audit_url, "GET", "/audit/denials", self.tb.erp_audit_token)[1]["records"]

    def test_mcp_door_refuses_and_logs_a_denial(self):
        _, grant, token = self.worker(max_calls=50, root_over={"max_calls": 60})
        for label, where, value in BAD:
            with self.subTest(case=label):
                result = mcp_call(self.tb.mcp_url, token, "po_create", mcp_args(where, value))
                self.assert_denied(result, "policy", "args.invalid", grant_id=grant["grant_id"], orders_before=[])
        self.assertEqual(self.orders(), [])

    def test_erp_door_refuses_and_logs_a_denial(self):
        _, grant, token = self.worker(max_calls=50, root_over={"max_calls": 60})
        for label, where, value in BAD:
            with self.subTest(case=label):
                dec = self.assert_direct_denied(self.erp(erp_body(where, value), token=token), 403, "policy",
                                                "args.invalid", [])
                self.assertEqual(dec["grant_id"], grant["grant_id"])
                self.assertEqual(self.erp_denials()[-1]["reason"], "args.invalid")
        self.assertEqual(self.orders(), [])

    def test_the_reviewers_request_at_the_erp_door(self):
        """R3-03 as sent: a worker token, the ERP write door, sku "\\ud800" as JSON text."""
        _, grant, token = self.worker()
        raw = (b'{"vendor_id":"V-100","currency":"USD","idempotency_key":"p1","lines":'
               b'[{"sku":"\\ud800","qty":1,"unit_price_minor":100}]}')
        dec = self.assert_direct_denied(self.erp(raw=raw, token=token), 403, "policy", "args.invalid", [])
        self.assertEqual((dec["grant_id"], dec["task_id"]), (grant["grant_id"], "task-1"))
        allows = [d for d in self.decisions() if d["decision"] == "allow"]
        self.assertEqual(allows, [], "the poisoned create was allowed")
        self.assertEqual(self.orders(), [])

    def test_a_lone_surrogate_at_the_mcp_door_over_raw_http(self):
        """The Python MCP client cannot encode the string, so the JSON-RPC request is sent by hand."""
        _, grant, token = self.worker()
        body = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"po_create","arguments":'
                '{"vendor_id":"V-100","currency":"USD","idempotency_key":"p1",'
                '"lines":[{"sku":"\\ud800","qty":3,"unit_minor":15000}]},'
                '"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",'
                '"io.modelcontextprotocol/clientCapabilities":{}}}}').encode()
        req = urllib.request.Request(self.tb.mcp_url, data=body, method="POST", headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
            "Mcp-Method": "tools/call", "Mcp-Name": "po_create"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                status, answer = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, answer = e.code, e.read()
        self.assertEqual(status, 200, answer[:300])               # the request reached the tool
        result = json.loads(answer)["result"]
        self.assertIs(result["isError"], True)
        self.assertEqual(result["structuredContent"]["reason_codes"], ["args.invalid"])
        dec = self.decision(result["structuredContent"]["decision_id"])
        self.assertEqual((dec["decision"], dec["stage"], dec["grant_id"]), ("deny", "policy", grant["grant_id"]))
        self.assertEqual([d for d in self.decisions() if d["decision"] == "allow"], [])
        self.assertEqual(self.orders(), [], "a poisoned order exists")

    def test_good_requests_pass_both_doors(self):
        _, grant, token = self.worker()
        result = mcp_call(self.tb.mcp_url, token, "po_create", create_args("ok-mcp"))
        self.assertFalse(result.is_error, result)
        status, out = self.erp(erp_body("idempotency_key", "ok-direct"), token=token)
        self.assertEqual(status, 201, out)
        self.assertEqual(len(self.orders()), 2)
