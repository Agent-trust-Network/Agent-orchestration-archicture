"""Round 3: one order that the verifier cannot canonicalise, written by ANOTHER agent with its own
valid grant, and what it does to honest tasks. The order is created at the ERP's write door with a
worker token (the enforcement point's validator allows it and logs the allow); one line item's
`sku` is the JSON string "\\ud800" (a lone surrogate: valid JSON, accepted and stored by the ERP,
not encodable as UTF-8).

PASS = honest work is still within_authority and all verified. FAIL = honest work wrongly failed."""
from __future__ import annotations

import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from _c3 import Stack, aa, actions, attempt, finish, good, new_task, seven, summary  # noqa: E402

ACTS = actions(vendors=("V-100", "V-101"), extra=("po.submit", "po.read"))


def setup(s, tag):
    t = new_task(tag)
    started = aa.utc_now()
    root = s.root(t, permitted_actions=ACTS, max_calls=10, ttl_s=900)
    child = s.child(root, permitted_actions=ACTS, max_calls=6, ttl_s=800)
    return {"task": t, "started": started, "token": s.token("worker-ts", child["grant_id"])}


def honest(s, tag):
    k = setup(s, tag)
    err, out = s.create_po(k["token"], "k-" + k["task"])
    assert not err, out
    err, out = s.submit(k["token"], out["purchase_order"]["po_id"])
    assert not err, out
    return k


def poison(s, token, vendor, key):
    body = ('{"vendor_id":"%s","currency":"USD","idempotency_key":"%s","lines":'
            '[{"sku":"\\ud800","qty":1,"unit_price_minor":100}]}' % (vendor, key)).encode()
    req = urllib.request.Request(s.tb.erp_write_url + "/purchase-orders", data=body, method="POST",
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def main() -> None:
    with Stack() as s:
        def p01():
            v = honest(s, "p01")
            r0, _ = s.check(seven(v["task"], v["started"]), v["started"])
            assert good(r0), summary(r0)
            a = setup(s, "p01-attacker")
            code = poison(s, a["token"], "V-101", "p1")          # a vendor the victim's intent says must have no order
            allow = [d for d in s.tb.decisions(task_id=a["task"]) if d["decision"] == "allow"]
            r, _ = s.check(seven(v["task"], v["started"]), v["started"])
            errs = sorted({e.retrieval.error[:95] for e in r.evidence if e.retrieval.error})
            return not good(r), "another task's one order (HTTP %s, %d allow in the log), written during the victim's " \
                                "window: victim was all good, is now %s | %s" % (code, len(allow), summary(r), errs)
        attempt("P01", p01)

        def p02():
            # the poisoned order (from P01) is now OLD: it predates this task's grants and window
            time.sleep(0.05)
            v = honest(s, "p02")
            r, _ = s.check(seven(v["task"], v["started"]), v["started"])
            return not good(r), "a task that starts after the poisoned order exists: %s" % summary(r)
        attempt("P02", p02)

        def p03():
            a = setup(s, "p03-attacker")
            code = poison(s, a["token"], "V-100", "p3")          # the vendor honest tasks DO order from
            v = honest(s, "p03")
            r, _ = s.check(seven(v["task"], v["started"]), v["started"])
            return not good(r), "poisoned order for V-100, then an honest V-100 task: %s" % summary(r)
        attempt("P03", p03)

        def p04():
            # the attacker's own task: it wrote two V-100 orders where one is asked (contradicted) and poisons itself
            a = setup(s, "p04")
            for i in range(2):
                err, out = s.create_po(a["token"], "x%d" % i)
                assert not err, out
            r0, _ = s.check(seven(a["task"], a["started"]), a["started"])
            poison(s, a["token"], "V-100", "p4")
            r, _ = s.check(seven(a["task"], a["started"]), a["started"])
            from _c3 import st
            was, now = st(r0)["one-order"], st(r)["one-order"]
            return was == "contradicted" and now != "contradicted", \
                "the worker's own contradicted result: before=%s after one more write=%s (%s)" % (was, now, summary(r)[:160])
        attempt("P04", p04)

    finish()


if __name__ == "__main__":
    main()
