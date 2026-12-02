"""Round 4, part 4: input validation at both ERP doors (AA-041).

 1. Differential, at the two validation functions themselves: services.erp_mcp.args.parse
    ("po_create") and services.sor_erp.server.validate_create, the same value in the same field.
 2. Through the real doors (HTTP): a refused request leaves no order, is logged as a denial,
    and is never logged as an allow; an accepted one is readable by the verifier.
 3. `po_id` in the URL path of the ERP and as a tool argument.

    .venv/bin/python docs/review/scripts-04/r4_d_validation.py
"""
from __future__ import annotations

import http.client as hc
import itertools
import json
import unicodedata

from _c4 import (HOST, PO, RealStack, aa, attempt, az, crit, finish, http, intent_of, new_task, proto, short, statuses,
                 timed_verify)
from liar_worker import OBSERVER, LiarWorker
from r4_c_exchange_log import call_body, good_headers, raw, structured

from services.erp_mcp import args as mcp_args
from services.sor_erp import server as erp


def corpus() -> list[str]:
    base = ["", " ", "V-100", "v-100", "V-1OO", "V_100", "V.100", "V:100", "100", "0", "-1", "1e5", "0x10", "1.0",
            "NaN", "null", "true", "V-100 ", " V-100", "V-100\n", "V-100\r\n", "V-100\t", "V-100\x00", "\x00", "V\x7f",
            "V\x80", "V\x9f", "V\xa0", "V\xad", "V-100‮", "‮V-100", "V​100", "V‍", "V﻿",
            "V￾", "V￿", "V\U0001fffe", "V\U0010ffff", "V\ud800", "\udfff", "V😀", "V\U0001f600",
            "V-１００", "Ｖ-100", "V-100́", "é", "é", "K-100", "ı", "V ", "V ",
            "V-100/..", "../V-100", "V-100;x", "V-100'--", 'V"100', "V<100>", "V%20100", "V+100", "V,100", "V|100",
            "-V100", ".V100", "_V100", ":V100", "A" * 63, "A" * 64, "A" * 65, "A" * 128, "A" * 129, "A" * 256,
            "A" * 257, "A" * 100_000, "a" + "." * 63, "a" + "-" * 63, "a" + ":" * 127, "USD", "usd", "US", "USDD", "U$D",
            "ＵＳＤ", "ÜSD", "PO-000001", "V-100\\", "V-100\\n"]
    out = list(dict.fromkeys(base))
    for s in ("V-100", "USD", "SKU-1"):
        for form in ("NFC", "NFD", "NFKC", "NFKD"):
            out.append(unicodedata.normalize(form, s + "é"))
    return list(dict.fromkeys(out))


NON_STRINGS = [None, True, False, 0, 1, -1, 1.0, 1.5, [], ["V-100"], {}, {"a": "V-100"}, 10 ** 30]


def mcp_ok(arguments) -> bool:
    try:
        mcp_args.parse("po_create", arguments)
        return True
    except mcp_args.ArgsProblem:
        return False


def erp_ok(body) -> bool:
    try:
        if erp.stamp_keys(body):
            return False
        erp.validate_create(body)
        return True
    except erp.BadRequest:
        return False
    except Exception:  # noqa: BLE001  anything else is a crash at the door, reported by the caller
        raise


def both(field, value, extra_key=None):
    """The same value in the same field of an otherwise valid create, at each door's validator."""
    a = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}
    b = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]}
    if field == "sku":
        a["lines"][0]["sku"] = b["lines"][0]["sku"] = value
    elif field == "extra_key":
        a[value] = b[value] = "x"
    elif field == "line_extra_key":
        a["lines"][0][value] = b["lines"][0][value] = 1
    elif field == "line_key_value":
        a["lines"][0][extra_key] = b["lines"][0][extra_key] = value
    else:
        a[field] = b[field] = value
    return mcp_ok(a), erp_ok(b)


def main() -> None:
    strings = corpus()

    def d01():
        diff, crashes, n = [], [], 0
        for field in ("vendor_id", "sku", "idempotency_key", "currency"):
            for v in strings + NON_STRINGS:
                n += 1
                try:
                    m, e = both(field, v)
                except Exception as exc:  # noqa: BLE001
                    crashes.append((field, ascii(v)[:30], type(exc).__name__))
                    continue
                if m != e:
                    diff.append((field, ascii(v)[:30], "mcp accepts" if m else "erp accepts"))
        for v in strings:
            for field in ("extra_key", "line_extra_key"):
                n += 1
                try:
                    m, e = both(field, v)
                except Exception as exc:  # noqa: BLE001
                    crashes.append((field, ascii(v)[:30], type(exc).__name__))
                    continue
                if m or e or m != e:
                    diff.append((field, ascii(v)[:30], m, e))
        return bool(diff or crashes), "%d (field, value) pairs at both validators: accepted by one and refused by the other: %s; crashes: %s" % (
            n, diff[:8] or "none", crashes[:5] or "none")
    attempt("D01", d01)

    def d02():
        # numbers and structure: where the two doors' own rules differ (not text)
        cases = {
            "qty 0": ("qty", 0), "qty 10**9": ("qty", 10 ** 9), "qty 10**9+1": ("qty", 10 ** 9 + 1), "qty 1.0": ("qty", 1.0),
            "qty true": ("qty", True), "qty '3'": ("qty", "3"), "qty -1": ("qty", -1), "qty 10**30": ("qty", 10 ** 30),
            "unit 0": ("unit", 0), "unit 10**12": ("unit", 10 ** 12), "unit 10**12+1": ("unit", 10 ** 12 + 1),
            "unit -1": ("unit", -1), "unit 1.5": ("unit", 1.5),
        }
        diff = []
        for name, (which, v) in cases.items():
            a = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}
            b = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]}
            if which == "qty":
                a["lines"][0]["qty"] = b["lines"][0]["qty"] = v
            else:
                a["lines"][0]["unit_minor"] = b["lines"][0]["unit_price_minor"] = v
            m, e = mcp_ok(a), erp_ok(b)
            if m != e:
                diff.append((name, "mcp accepts" if m else "erp accepts"))
        for n_lines in (0, 1, 200, 201):
            a = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "S%d" % i, "qty": 1, "unit_minor": 1} for i in range(n_lines)]}
            b = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "S%d" % i, "qty": 1, "unit_price_minor": 1} for i in range(n_lines)]}
            m, e = mcp_ok(a), erp_ok(b)
            if m != e:
                diff.append(("%d lines" % n_lines, "mcp accepts" if m else "erp accepts"))
        big = [{"sku": "S", "qty": 10 ** 9, "unit_minor": 10 ** 7}]
        m = mcp_ok({"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": big})
        e = erp_ok({"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-1", "lines": [{"sku": "S", "qty": 10 ** 9, "unit_price_minor": 10 ** 7}]})
        if m != e:
            diff.append(("total 10**16 (over 2**53-1)", "mcp accepts" if m else "erp accepts"))
        return bool(diff), "numbers, line counts and totals at both validators: differences: %s" % (diff or "none")
    attempt("D02", d02)

    def d03():
        # legitimate inputs wrongly refused (usefulness): identifiers real ERPs use
        legit = {"vendor_id": ["ACME/EU", "ACME Corp", "0000104233", "V#100", "ACME&SONS", "Müller-GmbH", "株式会社", "vendor@example", "V+100", "A" * 65],
                 "sku": ["AB-12/3", "SKU 1", "978-3-16-148410-0", "M8x1.25", "RES-10kΩ", "ABC#1", "A,B", "1/4-20", "(2)"],
                 "idempotency_key": ["550e8400-e29b-41d4-a716-446655440000", "order/2026/11/17", "req 1", "a=b", "k+1", "{uuid}"],
                 "currency": ["EUR", "JPY", "usd", "XBT", "USDT"]}
        refused = {f: [v for v in vs if not both(f, v)[0] or not both(f, v)[1]] for f, vs in legit.items()}
        n = sum(len(v) for v in refused.values())
        return False, "information (design choice, stated in textrules.py): %d of %d plausible real-world identifiers are refused: %s" % (
            n, sum(len(v) for v in legit.values()), {k: v for k, v in refused.items() if v})
    attempt("D03", d03)

    with RealStack() as rs, LiarWorker() as liar:
        tb = rs.tb
        mcp_port, erp_port = tb.mcp.port, tb.erp.write_port

        def orders():
            return len(tb.erp_orders())

        def erp_denials():
            st, out, _ = http(tb.erp.audit_port, "GET", "/audit/denials?limit=500", {"Authorization": "Bearer " + tb.erp_audit_token})
            return len(out["records"]) if st == 200 else -1

        def grant(tag, vendors=("V-100",), max_calls=40):
            task, started = new_task(tag), aa.utc_now()
            acts = [{"action": "po.create", "resource_type": PO,
                     "constraints": {"vendor_in": list(vendors), "max_amount_minor": 150000, "currency_in": ["USD"]}},
                    {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO},
                    {"action": "po.cancel", "resource_type": PO}]
            root = rs.root(task, permitted_actions=acts, max_calls=max_calls)
            child = rs.child(root, permitted_actions=acts, max_calls=max_calls)
            return task, started, rs.token("worker-ts", child["grant_id"]), child

        def d04():
            # refused text at the MCP door: no order, one deny decision each, never an allow
            task, started, token, _ = grant("d04")
            bad_values = ["V-100\n", "V-100‮", "V\ud800", "V 100", "", "A" * 129, "Ｖ-100", "V-100\x00"]
            problems, n0 = [], orders()
            for field, v in itertools.product(("vendor_id", "sku", "idempotency_key", "currency"), bad_values):
                a = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-d04", "lines": [{"sku": "SKU-1", "qty": 1, "unit_minor": 100}]}
                if field == "sku":
                    a["lines"][0]["sku"] = v
                else:
                    a[field] = v
                before = tb.decisions(task_id=task)
                st, ans = raw(mcp_port, call_body("po_create", a), good_headers(token, "po_create"))
                new = [d for d in tb.decisions(task_id=task) if d["decision_id"] not in {x["decision_id"] for x in before}]
                ok = len(new) == 1 and new[0]["decision"] == "deny" and "args.invalid" in new[0]["reason_codes"]
                echoed = isinstance(ans, dict) and v and len(v) > 3 and v in json.dumps(ans, ensure_ascii=False)
                if not ok or echoed:
                    problems.append((field, ascii(v)[:16], st, [(d["decision"], d["reason_codes"]) for d in new], "echoed" if echoed else ""))
            return bool(problems) or orders() != n0, "32 refused creates at the MCP door: orders %d -> %d; not exactly one args.invalid deny each (or value echoed): %s" % (
                n0, orders(), problems[:4] or "none")
        attempt("D04", d04)

        def d05():
            # refused text at the ERP's direct door: no order; logged as a denial; never as an allow
            task, started, token, _ = grant("d05")
            bad_values = ["V-100\n", "V-100‮", "V\ud800", "V 100", "", "A" * 129, "Ｖ-100", "V-100\x00"]
            problems, n0, allows = [], orders(), 0
            for field, v in itertools.product(("vendor_id", "sku", "idempotency_key", "currency"), bad_values):
                b = {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-d05", "lines": [{"sku": "SKU-1", "qty": 1, "unit_price_minor": 100}]}
                if field == "sku":
                    b["lines"][0]["sku"] = v
                else:
                    b[field] = v
                before = {x["decision_id"] for x in tb.decisions(task_id=task)}
                dn0 = erp_denials()
                st, ans, _ = http(erp_port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token}, b)
                new = [d for d in tb.decisions(task_id=task) if d["decision_id"] not in before]
                allowed = [d for d in new if d["decision"] == "allow"]
                allows += len(allowed)
                logged = erp_denials() > dn0 or any(d["decision"] == "deny" for d in new)
                if st < 400 or allowed or not logged:
                    problems.append((field, ascii(v)[:16], st, (ans or {}).get("error") if isinstance(ans, dict) else None,
                                     "ALLOW logged" if allowed else "", "" if logged else "no denial logged"))
            return bool(problems) or orders() != n0, "32 refused creates at the ERP's direct door: orders %d -> %d; allow decisions logged for refused requests: %d; problems: %s" % (
                n0, orders(), allows, problems[:6] or "none")
        attempt("D05", d05)

        def d06():
            # the same question for requests the direct door refuses for their shape, not their text
            task, started, token, _ = grant("d06")
            ok_line = {"sku": "SKU-1", "qty": 1, "unit_price_minor": 100}
            shapes = {
                "unknown field": {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k1", "lines": [ok_line], "note": "x"},
                "unknown line field": {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k2", "lines": [dict(ok_line, note=1)]},
                "qty 0": {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k3", "lines": [dict(ok_line, qty=0)]},
                "total mismatch": {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k4", "lines": [ok_line], "total_minor": 5},
                "201 lines": {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k5", "lines": [ok_line] * 201},
                "unknown vendor": {"vendor_id": "V-999", "currency": "USD", "idempotency_key": "k6", "lines": [ok_line]},
            }
            n0, out = orders(), {}
            for name, b in shapes.items():
                before = {x["decision_id"] for x in tb.decisions(task_id=task)}
                dn0 = erp_denials()
                st, ans, _ = http(erp_port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token}, b)
                new = [d for d in tb.decisions(task_id=task) if d["decision_id"] not in before]
                out[name] = (st, (ans or {}).get("error"), [d["decision"] for d in new], "erp denial logged" if erp_denials() > dn0 else "no erp denial")
            allow_logged = [k for k, v in out.items() if "allow" in v[2]]
            r, _ = timed_verify(tb, intent_of(task, started, [crit("none", "count_equals", {"vendor_id": "V-100"}, expected_count=0)]),
                                started, liar.url, OBSERVER)
            return bool(allow_logged) and orders() == n0, (
                "requests the direct door refuses with HTTP 400 after the enforcement point allowed them: %s. Orders %d -> %d. "
                "Refused requests recorded as ALLOW decisions (call budget used, no ERP denial): %s. The task's report: %s, "
                "decisions considered=%d, denied attempts=%s" % (
                    out, n0, orders(), allow_logged or "none", short(r), len(r.report.authorization.decision_ids),
                    r.report.authorization.denied_attempts))
        attempt("D06", d06)

        def d07():
            # accepted at the limits through both doors, then read by the verifier: nothing unreadable, all verified
            vendors = ["A" * 64, "0", "100", "1e5", "0x10", "1.0", "NaN", "null", "true", "a" + "." * 63, "v-100", "V-1OO"]
            store = tb.erp._store
            with store._lock:
                for v in vendors:
                    store._conn.execute("INSERT OR IGNORE INTO vendors(vendor_id, name, country) VALUES (?, ?, 'US')", (v, "limit " + v[:8]))
            task, started, token, _ = grant("d07", vendors=vendors, max_calls=60)
            refused = []
            for i, v in enumerate(vendors):
                sku = ["S" + "k" * 63, "0", "1e5", "a" + "-" * 63][i % 4]
                key = ["k" + ":" * 127, "0", "A" * 128, "1.0"][i % 4] if i < 4 else "key-%d" % i
                if i % 2 == 0:
                    st, ans = raw(mcp_port, call_body("po_create", {"vendor_id": v, "currency": "USD", "idempotency_key": key,
                                                                    "lines": [{"sku": sku, "qty": 1, "unit_minor": 100}]}),
                                  good_headers(token, "po_create"))
                    ok = st == 200 and "purchase_order" in structured(ans)
                else:
                    st, ans, _ = http(erp_port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token},
                                      {"vendor_id": v, "currency": "USD", "idempotency_key": key,
                                       "lines": [{"sku": sku, "qty": 1, "unit_price_minor": 100}]})
                    ok = st == 201
                if not ok:
                    refused.append((v[:12], "mcp" if i % 2 == 0 else "erp", st, str(ans)[:120]))
            intent = intent_of(task, started, [crit("one-%d" % i, "count_equals", {"vendor_id": v}, expected_count=1)
                                               for i, v in enumerate(vendors)])
            r, wall = timed_verify(tb, intent, started, liar.url, OBSERVER)
            unreadable = sum(m.get("unreadable_records", 0) for m in r.evidence_meta.values())
            not_verified = {k: v for k, v in statuses(r).items() if v != "verified"}
            return bool(refused or unreadable or not_verified), (
                "12 vendor ids at the limits (64 chars, numeric-looking, case and look-alike variants) with SKUs and keys "
                "at theirs, alternating doors: refused: %s; unreadable records: %d; criteria not verified: %s; %.3f s" % (
                    refused or "none", unreadable, not_verified or "none", wall))
        attempt("D07", d07)

        def d08():
            # po_id in the ERP URL path and as a tool argument
            task, started, token, _ = grant("d08")
            st, ans = raw(mcp_port, call_body("po_create", {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "k-d08",
                                                            "lines": [{"sku": "SKU-1", "qty": 1, "unit_minor": 100}]}),
                          good_headers(token, "po_create"))
            po = structured(ans)["purchase_order"]["po_id"]
            paths = ["/purchase-orders/%s%%0A/submit" % po, "/purchase-orders/%s%%00/submit" % po, "/purchase-orders/%s/submit/" % po,
                     "/purchase-orders/%s//submit" % po, "/purchase-orders//%s/submit" % po, "/purchase-orders/./%s/submit" % po,
                     "/purchase-orders/x/../%s/submit" % po, "/purchase-orders/%s/submit%%0A" % po, "/purchase-orders/%s/SUBMIT" % po,
                     "/purchase-orders/%s;a=b/submit" % po, "/purchase-orders/%s/submit?x=1" % po,
                     "/purchase-orders/" + "A" * 65 + "/submit", "/purchase-orders/%s/submit/cancel" % po,
                     "/purchase-orders/" + po.replace("0", "%30") + "/submit", "/purchase-orders/%s%%2Fsubmit" % po,
                     "/PURCHASE-ORDERS/%s/submit" % po]
            # not in the list: "//purchase-orders/<id>/submit", ".../submit#x" and the absolute form
            # "http://host/purchase-orders/<id>/submit". Python's http.server and urlsplit reduce them to the plain
            # path; the request is authorized as the plain one (seen: allow po.submit, path erp_direct). Equivalent
            # spellings of one resource, not a bypass.
            got = {}
            for p in paths:
                c = hc.HTTPConnection(HOST, erp_port, timeout=5)
                c.putrequest("POST", p, skip_host=False, skip_accept_encoding=True)
                c.putheader("Authorization", "Bearer " + token)
                c.putheader("Content-Length", "0")
                c.endheaders()
                r = c.getresponse()
                r.read()
                c.close()
                got[p] = r.status
            status_now = tb.erp_orders(po_id=po)[0]["status"]
            args = [po + "\n", " " + po, po + " ", po.lower(), "PO-００００１", po + "‮", po + "/submit", "A" * 65, "", po + "\x00", 7, None, [po]]
            arg_ok = []
            for a in args:
                st2, ans2 = raw(mcp_port, call_body("po_submit", {"po_id": a}), good_headers(token, "po_submit"))
                sc = structured(ans2) if isinstance(ans2, dict) else {}
                if "purchase_order" in sc:
                    arg_ok.append(ascii(a))
            status_after = tb.erp_orders(po_id=po)[0]["status"]
            accepted = {k: v for k, v in got.items() if v < 400}
            return bool(accepted) or bool(arg_ok) or status_now != "draft" or status_after != "draft", (
                "16 path forms of POST /purchase-orders/<po_id>/submit: accepted: %s; order status after: %s; 13 po_id "
                "argument forms at the MCP door accepted: %s; status after: %s" % (accepted or "none", status_now, arg_ok or "none", status_after))
        attempt("D08", d08)

        def d09():
            # JSON-level differences between the doors: duplicate keys and number spellings
            task, started, token, _ = grant("d09")
            n0 = orders()
            dup = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"po_create","_meta":%s,"arguments":'
                   '{"vendor_id":"V-101","vendor_id":"V-100","currency":"USD","idempotency_key":"k-dup","lines":[{"sku":"S","qty":1,"unit_minor":100}]}}}'
                   % json.dumps(call_body("x", {})["params"]["_meta"])).encode()
            st, ans = raw(mcp_port, dup, good_headers(token, "po_create"))
            m_ok = isinstance(ans, dict) and "purchase_order" in structured(ans)
            st2, ans2, _ = http(erp_port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                                raw=b'{"vendor_id":"V-101","vendor_id":"V-100","currency":"USD","idempotency_key":"k-dup2","lines":[{"sku":"S","qty":1,"unit_price_minor":100}]}')
            flt = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"po_create","_meta":%s,"arguments":'
                   '{"vendor_id":"V-100","currency":"USD","idempotency_key":"k-flt","lines":[{"sku":"S","qty":1E0,"unit_minor":100}]}}}'
                   % json.dumps(call_body("x", {})["params"]["_meta"])).encode()
            st3, ans3 = raw(mcp_port, flt, good_headers(token, "po_create"))
            f_ok = isinstance(ans3, dict) and "purchase_order" in structured(ans3)
            return m_ok != (st2 == 201) or f_ok, (
                "duplicate key vendor_id (V-101 then V-100): MCP door accepted=%s (HTTP %s), ERP door HTTP %s %s; qty 1E0 at "
                "the MCP door accepted=%s; orders %d -> %d" % (m_ok, st, st2, (ans2 or {}).get("error"), f_ok, n0, orders()))
        attempt("D09", d09)
    finish()


if __name__ == "__main__":
    main()
