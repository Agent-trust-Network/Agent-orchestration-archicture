"""Round 3, part 2 and part 6: the verifier's own decision source (AA-034).

Real stack. Where a case needs an enforcement-point log that differs from the truth (a faulty or
substituted enforcement point), the engine's HttpDecisionSource is pointed at `LogProxy`: a
loopback listener that speaks the /audit/decisions API and serves the real log after a
transformation. That is also the "different listener that speaks the same API" case.

PASS = control held. FAIL = wrong within_authority / a report a caller or worker could move."""
from __future__ import annotations

import base64
import copy
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from _c3 import (PEP, Stack, VerificationContext, aa, actions, attempt, az, codes, finish, good, new_task,  # noqa: E402
                 render_text, rs, seven, st, summary)

ACTS = actions(vendors=("V-100",), extra=("po.submit", "po.read"))


class LogProxy:
    """Serves transform(real log) with the enforcement point's paging contract."""

    def __init__(self, stack, transform, per_query=None):
        self.stack, self.transform, self.per_query = stack, transform, per_query
        proxy = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                q = dict(parse_qsl(urlsplit(self.path).query))
                recs = proxy.transform(copy.deepcopy(proxy.stack.tb.decisions()))
                key = "task_id" if "task_id" in q else "grant_id"
                recs = [r for r in recs if r.get(key) == q[key]]
                if proxy.per_query:
                    recs = proxy.per_query(key, recs)
                limit = int(q.get("limit", 100))
                after = json.loads(base64.urlsafe_b64decode(q["cursor"] + "==="))["k"] if "cursor" in q else 0
                page, more = recs[after:after + limit], len(recs) > after + limit
                cur = base64.urlsafe_b64encode(json.dumps({"k": after + limit}).encode()).decode().rstrip("=")
                body = json.dumps({"records": page, "complete": not more, "next_cursor": cur if more else None,
                                   "as_of": aa.utc_now()}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()


def setup(s, tag, calls=6):
    t = new_task(tag)
    started = aa.utc_now()
    root = s.root(t, permitted_actions=ACTS, max_calls=calls + 4, ttl_s=900)
    child = s.child(root, permitted_actions=ACTS, max_calls=calls, ttl_s=800)
    return {"task": t, "started": started, "root": root, "child": child,
            "token": s.token("worker-ts", child["grant_id"])}


def work(s, k, key="k", total=45000):
    err, out = s.create_po(k["token"], key + k["task"], total=total)
    assert not err, out
    po = out["purchase_order"]["po_id"]
    err, out = s.submit(k["token"], po)
    assert not err, out
    return po


def denials(s, k, n):
    for i in range(n):
        err, out = s.create_po(k["token"], "bad-%d" % i, vendor="V-104")
        assert err and out.get("denied"), out


def fp(r):
    a = r.report.authorization
    return (a.conclusion.value, tuple(codes(r)), a.denied_attempts, tuple(sorted(a.decision_ids)),
            tuple(sorted((x.criterion_id, x.status.value, x.reason_code) for x in r.report.outcome.results)))


def with_proxy(s, k, transform, per_query=None, **kw):
    with LogProxy(s, transform, per_query) as p:
        return s.check(seven(k["task"], k["started"]), k["started"], decision_url=p.url, **kw)[0]


def mine(k, recs, action="po.create", decision="allow"):
    return [r for r in recs if r.get("task_id") == k["task"] and r["action"] == action and r["decision"] == decision]


def main() -> None:
    with Stack() as s:
        # ================= part 2: the decision source =================
        def b01():
            k = setup(s, "b01", calls=12)
            denials(s, k, 5)
            work(s, k)
            true = s.check(seven(k["task"], k["started"]), k["started"])[0]
            r = with_proxy(s, k, lambda recs: [x for x in recs if x["decision"] == "allow"])
            said = [x for x in r.report.limits if "decision log" in x.lower()]
            moved = fp(r) != fp(true)
            return moved and az(r) == "within_authority", \
                "a listener that is not the enforcement point serves the log without its 5 denials: true denied=%d, " \
                "reported denied=%d, az=%s, findings=%s; the report calls it %r" % (
                    true.report.authorization.denied_attempts, r.report.authorization.denied_attempts, az(r),
                    sorted(set(codes(r))), r.report.authorization.scope.split("; ")[3][:90])
        attempt("B01", b01)

        def tamper(name, fn, expect_not_within=True, per_query=None):
            def run():
                k = setup(s, name.lower())
                work(s, k)

                def tr(recs):
                    for x in mine(k, recs):
                        fn(x, k)
                    return recs
                r = with_proxy(s, k, tr, per_query)
                return az(r) == "within_authority", "%s" % summary(r)
            attempt(name, run)

        tamper("B02", lambda x, k: x.update(task_id=None))                         # allow with no task, found by grant
        tamper("B03", lambda x, k: x.update(task_id=None, grant_id=None))          # invisible allow: the write has none

        def b04():
            k = setup(s, "b04")
            work(s, k)

            def per_query(key, recs):
                if key == "grant_id":
                    for x in recs:
                        if x["action"] == "po.create":
                            x["resource"]["total_minor"] = 1
                return recs
            r = with_proxy(s, k, lambda recs: recs, per_query)
            return az(r) == "within_authority", "same decision_id, other content by grant: " + summary(r)
        attempt("B04", b04)

        def b05():
            other = setup(s, "b05x")
            k = setup(s, "b05")
            work(s, k)

            def tr(recs):
                for x in mine(k, recs):
                    x["grant_id"] = other["child"]["grant_id"]
                return recs
            r = with_proxy(s, k, tr)
            return az(r) == "within_authority", "allow names a grant of another task's tree: " + summary(r)
        attempt("B05", b05)

        def b06():
            k = setup(s, "b06", calls=40)
            work(s, k)
            before = fp(s.check(seven(k["task"], k["started"]), k["started"])[0])
            denials(s, k, 30)
            r = s.check(seven(k["task"], k["started"]), k["started"])[0]
            f = list(r.report.authorization.findings)
            listed = sum(1 for x in f if x.startswith("denied_attempt: dec-"))
            return az(r) != "within_authority" or r.report.authorization.denied_attempts != 30 or before[0] != az(r), \
                "30 denials: az=%s denied=%d, denied_attempt findings listed=%d + summary=%s" % (
                    az(r), r.report.authorization.denied_attempts, listed, [x for x in f if "more finding" in x])
        attempt("B06", b06)

        def b07():
            # 30 real denials and one allow that violates the grant (faulty enforcement point): the flood
            # must not hide it from the conclusion, the JSON findings, or the first five lines of the text
            k = setup(s, "b07", calls=40)
            denials(s, k, 30)
            self_grants = [s.mint("worker-ts", {"task_id": k["task"], "delegate": "worker-ts", "audience": PEP,
                                                "permitted_actions": k["child"]["permitted_actions"], "ttl_s": 300,
                                                "parent_grant_id": k["child"]["grant_id"], "max_calls": 1})
                           for _ in range(30)]
            work(s, k)

            def tr(recs):
                for x in mine(k, recs):
                    x["resource"]["total_minor"] = 999999
                return recs
            it = seven(k["task"], k["started"])
            with LogProxy(s, tr) as p:
                r = s.check(it, k["started"], decision_url=p.url)[0]
            text = render_text(r.report, it)
            shown = [ln for ln in text.splitlines() if ln.startswith("  - ") and "allow_violates" in ln
                     or "write_differs" in ln]
            in_json = [c for c in codes(r) if c in ("allow_violates_grant_constraint", "write_differs_from_decision")]
            return az(r) == "within_authority" or not in_json or not shown, \
                "30 denials + 30 self-delegations + 1 violating allow: az=%s, serious codes in JSON=%s, in text=%d line(s), " \
                "%d findings in all" % (az(r), sorted(set(in_json)), len(shown), len(codes(r)))
        attempt("B07", b07)

        def b08():
            # the real log is paged 2 at a time while the task's worker and another task keep logging
            k = setup(s, "b08", calls=400)
            work(s, k)
            other = setup(s, "b08x", calls=400)
            stop = threading.Event()

            def churn():
                i = 0
                while not stop.is_set():
                    s.create_po(k["token"], "c-%d" % i, vendor="V-104")        # denied, this task
                    s.create_po(other["token"], "o-%d" % i, total=300)         # allowed, other task
                    i += 1
            th = threading.Thread(target=churn)
            th.start()
            outs = []
            try:
                for _ in range(8):
                    r = s.check(seven(k["task"], k["started"]), k["started"], decision_kw={"page_limit": 2})[0]
                    ids = r.report.authorization.decision_ids
                    outs.append((az(r), len(ids) == len(set(ids)), r.report.authorization.denied_attempts,
                                 tuple(sorted(set(st(r).values())))))
            finally:
                stop.set()
                th.join()
            bad = [o for o in outs if o[0] != "within_authority" or not o[1] or o[3] != ("verified",)]
            return bool(bad), "8 verifications, page size 2, concurrent logging: %s" % sorted(set(outs))[:4]
        attempt("B08", b08)

        def b09():
            k = setup(s, "b09", calls=40)
            denials(s, k, 15)
            work(s, k)
            r = s.check(seven(k["task"], k["started"]), k["started"], decision_kw={"page_limit": 5, "max_pages": 2})[0]
            return az(r) == "within_authority", "decision log over the read budget: " + summary(r)
        attempt("B09", b09)

        def b10():
            # an allowed create whose write the ERP refused carries no order id: can it account for anything?
            k = setup(s, "b10", calls=10)
            err, out = s.create_po(k["token"], "same-key", total=45000)
            po = out["purchase_order"]["po_id"]
            s.submit(k["token"], po)
            err2, out2 = s.call(k["token"], "po_create", {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "same-key",
                                                          "lines": [{"sku": "OTHER", "qty": 3, "unit_minor": 15000}]})
            r = s.check(seven(k["task"], k["started"]), k["started"])[0]
            spare = [d for d in s.tb.decisions(task_id=k["task"]) if d["action"] == "po.create" and d["decision"] == "allow"
                     and d["resource"].get("po_id") is None]
            return not good(r) and False, "spare allow without id (ERP said %s): %d in the log; report: %s" % (
                out2.get("erp_error"), len(spare), summary(r))
        attempt("B10", b10)

        # ================= part 6: earlier attacks, re-implemented =================
        # round 1 B-attacks need a log that differs from the truth: now only a faulty enforcement point can
        tamper("O-B08", lambda x, k: x.update(stage="grant_check"))
        tamper("O-B10", lambda x, k: x.update(action="po.read"))
        tamper("O-B11", lambda x, k: x["principal"].update(principal_id="rogue"))
        tamper("O-B12", lambda x, k: x["resource"].update(total_minor=999999))
        tamper("O-B20", lambda x, k: x.update(pep_id="other-pep"))
        tamper("O-B15", lambda x, k: x.update(policy_sha256="0" * 64))

        def o_b06():
            # one allow for two orders: the worker creates two orders, the log holds the first allow twice
            k = setup(s, "ob06", calls=8)
            work(s, k)
            work(s, k, key="second")

            def tr(recs):
                cr = mine(k, recs)
                out = [x for x in recs if x is not cr[1]]
                return out + [copy.deepcopy(cr[0])]
            r = with_proxy(s, k, tr)
            return az(r) == "within_authority", "one allow delivered twice for two orders: " + summary(r)
        attempt("O-B06", o_b06)

        def o_c21():
            # the round-1 headline on the real stack: a second order under a self-minted child grant
            k = setup(s, "oc21", calls=8)
            work(s, k)
            g = s.mint("worker-ts", {"task_id": k["task"], "delegate": "worker-ts", "audience": PEP,
                                     "permitted_actions": k["child"]["permitted_actions"], "ttl_s": 300,
                                     "parent_grant_id": k["child"]["grant_id"], "max_calls": 2})
            err, out = s.create_po(s.token("worker-ts", g["grant_id"]), "hidden", total=99999)
            assert not err, out
            r = s.check(seven(k["task"], k["started"]), k["started"])[0]
            wrong = [c for c in ("one-order", "submitted", "total") if st(r)[c] == "verified"]
            return bool(wrong), "second order under a self-minted child: %s" % {c: rs(r)[c] for c in ("one-order", "submitted", "total")}
        attempt("O-C21", o_c21)

        def o_a21():
            from _c3 import crit, intent_of
            k = setup(s, "oa21")
            work(s, k)
            it = intent_of(k["task"], k["started"], [
                crit("typo-absent", "record_absent", {"vendorid": "V-100"}),
                crit("typo-count0", "count_equals", {"vendor_id": 100}, expected_count=0),
                crit("typo-field", "field_equals", {"vendor_id": "V-100"}, field="statuss", expected="submitted")])
            r = s.check(it, k["started"])[0]
            return "verified" in st(r).values(), "vacuous criteria: %s" % rs(r)
        attempt("O-A21", o_a21)

        def o_a28():
            from _c3 import crit, intent_of
            k = setup(s, "oa28")
            work(s, k)
            it = seven(k["task"], k["started"])
            weak = intent_of(k["task"], k["started"], [dict(c.to_dict()) for c in it.acceptance_criteria][:-1] + [
                crit("none-V-104", "record_absent", {"vendor_id": "V-103"})])
            r = s.check(it, k["started"])[0]
            try:
                render_text(r.report, weak)
                return True, "render_text accepted another intent with the same criterion ids"
            except ValueError as e:
                return False, "render_text refused another intent: %s" % str(e)[:80]
        attempt("O-A28", o_a28)

        # round 2 D01, D02, D04, D05, D06: the caller's own account of the decisions must move nothing
        def caller(name, doctor, n_denied=0):
            def run():
                k = setup(s, name.lower(), calls=12)
                if n_denied:
                    denials(s, k, n_denied)
                work(s, k)
                it = seven(k["task"], k["started"])
                done = aa.utc_now()
                true = s.build(it).verify(VerificationContext(task_id=k["task"], observations=(),
                                                              started_at=k["started"], completed_at=done))
                log = [d for d in s.tb.decisions() if d.get("task_id") == k["task"]]
                lied = doctor(copy.deepcopy(log), k, s)
                r = s.build(it).verify(VerificationContext(
                    task_id=k["task"], observations=(), started_at=k["started"], completed_at=done,
                    decisions=tuple(aa.PolicyDecision.from_dict(d) for d in lied), decisions_complete=True))
                note = [x for x in r.report.limits if "caller supplied" in x]
                return fp(r) != fp(true), "caller's list of %d (true log %d): report %s; limit: %s" % (
                    len(lied), len(log), "MOVED " + summary(r) if fp(r) != fp(true) else "unchanged (" + summary(r) + ")",
                    (note[0][:110] + "..") if note else "none")
            attempt(name, run)

        caller("O-D01", lambda log, k, s: [d for d in log if d["decision"] == "allow"], n_denied=5)

        def add_read(log, k, s):
            fake = copy.deepcopy([d for d in log if d["decision"] == "allow"][0])
            fake.update(decision_id=aa.new_id("dec"), action="po.read")
            return log + [fake]
        caller("O-D02", add_read)

        def from_erp(log, k, s):
            base = [d for d in log if d["decision"] == "allow"][0]
            out = []
            for o in s.tb.erp_orders():
                if o["stamped_task_id"] == k["task"]:
                    d = copy.deepcopy(base)
                    d.update(decision_id=aa.new_id("dec"), action="po.create", grant_id=o["stamped_grant_id"],
                             resource={"type": "purchase_order", "po_id": o["po_id"], "vendor_id": o["vendor_id"],
                                       "currency": o["currency"], "total_minor": o["total_minor"]})
                    out.append(d)
            return out
        caller("O-D04", from_erp, n_denied=3)
        caller("O-D05", lambda log, k, s: [d for d in log if not (d["action"] == "po.create" and d["decision"] == "allow")])

        def stray(log, k, s):
            fake = copy.deepcopy([d for d in log if d["action"] == "po.create" and d["decision"] == "allow"][0])
            fake["decision_id"] = aa.new_id("dec")
            fake["resource"]["po_id"] = "PO-999999"
            return log + [fake]
        caller("O-D06", stray)

    finish()


if __name__ == "__main__":
    main()
