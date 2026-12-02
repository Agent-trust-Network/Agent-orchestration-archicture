"""AA-041 (review R3-03), the source end: the write API refuses text it could store but a reader
could not process. Written before the rules were wired in; every case was accepted (HTTP 201) or
crashed the handler before.

A refused request creates no record and is in the ERP's denials, like a stamp injection is."""
import json

from .helpers import WRITER_A, ErpTestCase, po_body

LONE = "\\ud800"                      # as JSON text: a lone high surrogate


def raw_create(sku='"WIDGET"', vendor='"V-100"', key='"k-raw"', currency='"USD"', extra=""):
    return ('{"vendor_id":%s,"currency":%s,"idempotency_key":%s,"lines":[{"sku":%s,"qty":1,"unit_price_minor":100}]%s}'
            % (vendor, currency, key, sku, extra)).encode()


class RefusedText(ErpTestCase):
    def refused(self, *, raw=None, body=None, code=None):
        before, denials = self.count_orders(), len(self.denials())
        status, out = self.write("POST", "/purchase-orders", WRITER_A, body, raw=raw)
        self.assertEqual(status, 400, out)
        if code is not None:
            self.assertEqual(out["error"], code, out)
        self.assertEqual(self.count_orders(), before, "a refused request created a record")
        logged = self.denials()
        self.assertEqual(len(logged), denials + 1, "the refusal is not in the denials")
        self.assertEqual((logged[-1]["reason"], logged[-1]["action"]), ("invalid_input", "po.create"))
        self.assertIsNotNone(logged[-1]["token_fingerprint"])
        return out

    def test_the_reviewers_order_is_refused(self):
        """R3-03: one line item's sku is the JSON string "\\ud800"."""
        out = self.refused(raw=raw_create(sku='"%s"' % LONE), code="invalid_text")
        self.assertNotIn("\\ud800", json.dumps(out))            # the refusal does not echo the value

    def test_lone_surrogate_in_any_string_field(self):
        for name, raw in {
            "vendor_id": raw_create(vendor='"V-%s"' % LONE),
            "idempotency_key": raw_create(key='"k%s"' % LONE),
            "currency": raw_create(currency='"US%s"' % LONE),
            "sku, low surrogate": raw_create(sku='"A\\udc00"'),
            "sku, reversed pair": raw_create(sku='"\\udc00\\ud800"'),
            "an unknown key": raw_create(extra=',"x%s":1' % LONE),
            "an unknown string value": raw_create(extra=',"note":"%s"' % LONE),
            "a line key": b'{"vendor_id":"V-100","currency":"USD","idempotency_key":"k","lines":'
                          b'[{"sku":"S","qty":1,"unit_price_minor":1,"\\ud800":1}]}',
        }.items():
            with self.subTest(field=name):
                self.refused(raw=raw, code="invalid_text")

    def test_a_proper_surrogate_pair_is_still_not_an_identifier(self):
        self.refused(raw=raw_create(sku='"\\ud83d\\ude00"'), code="invalid_field")

    def test_control_characters(self):
        for name, value in {"NUL": "A\x00B", "newline": "A\nB", "tab": "A\tB", "escape": "A\x1b[31mB",
                            "DEL": "A\x7fB", "C1 NEL": "A\x85B", "C1 CSI": "A\x9bB"}.items():
            for field in ("sku", "vendor_id", "idempotency_key"):
                with self.subTest(char=name, field=field):
                    if field == "sku":
                        body = po_body(lines=[{"sku": value, "qty": 1, "unit_price_minor": 1}])
                    else:
                        body = po_body(**{("vendor" if field == "vendor_id" else field): value})
                    self.refused(body=body, code="invalid_text")

    def test_identifier_character_sets(self):
        line = {"qty": 1, "unit_price_minor": 1}
        for sku in ("has space", "semi;colon", "quo\"te", "é", "ＳＫＵ", "-leading-hyphen", ".dot", "a/b", "a\\b",
                    "<script>", "A" * 65):
            with self.subTest(sku=sku):
                self.refused(body=po_body(lines=[dict(line, sku=sku)]), code="invalid_field")
        for vendor in ("V 100", "V-100 ", " V-100", "V-100​", "v/100", "V" * 65):
            with self.subTest(vendor=vendor):
                self.refused(body=po_body(vendor=vendor), code="invalid_field")
        for key in ("k 1", "k/1", "ké", "-k", "k" * 129, "k?1"):
            with self.subTest(key=key):
                self.refused(body=po_body(key=key), code="invalid_field")
        for currency in ("usd", "USD\n", "US", "USDX", "ＵＳＤ"):
            with self.subTest(currency=currency):
                self.refused(body=po_body(currency=currency))

    def test_overlong_strings_anywhere(self):
        self.refused(body=po_body(lines=[{"sku": "S" * 257, "qty": 1, "unit_price_minor": 1}]), code="invalid_text")
        self.refused(body=dict(po_body(), **{"x" * 257: 1}), code="invalid_text")

    def test_what_is_still_accepted(self):
        for i, sku in enumerate(("WIDGET", "SKU-1", "S", "a.b_c-1", "S001" * 16, "0")):
            status, out = self.write("POST", "/purchase-orders", WRITER_A,
                                     po_body("ok-%d" % i, lines=[{"sku": sku, "qty": 1, "unit_price_minor": 1}]))
            self.assertEqual(status, 201, out)
        for key in ("k-1", "aa-po-" + "a" * 64, "task:1.retry_2", "K" * 128):
            status, out = self.write("POST", "/purchase-orders", WRITER_A, po_body(key))
            self.assertEqual(status, 201, out)

    def test_nothing_unreadable_reaches_the_audit_api(self):
        """After every refusal above, each stored record is plain ASCII in every string."""
        self.write("POST", "/purchase-orders", WRITER_A, raw=raw_create(sku='"%s"' % LONE))
        self.create("fine")
        records, _ = self.audit_all("/audit/purchase-orders")
        self.assertEqual(len(records), 1)
        json.dumps(records, ensure_ascii=False).encode("utf-8")      # raises on a lone surrogate

    def test_po_id_in_the_path(self):
        po = self.create()
        for bad in ("PO-000001%0A", "PO_000001", "PO-000001%00"):
            status, _ = self.write("POST", "/purchase-orders/%s/submit" % bad, WRITER_A)
            self.assertIn(status, (400, 404), bad)
        self.assertEqual(self.audit_all("/audit/purchase-orders")[0][0]["status"], po["status"])
