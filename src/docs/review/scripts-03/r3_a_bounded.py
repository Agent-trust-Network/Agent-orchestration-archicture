"""Round 3, part 1: wrong `verified` through the bounded reads (AA-035), on the real stack.

PASS = the control held. FAIL = a criterion was `verified` (or authorization `within_authority`)
although the facts in the system of record say otherwise."""
from __future__ import annotations

import sys
import threading
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from _c3 import (OTHERS, PEP, Stack, aa, actions, attempt, az, codes, crit, finish, intent_of, new_task, rs,  # noqa: E402
                 seven, st, summary)

WIDE = actions(vendors=("V-100", "V-101"))


def task(s, tag, *, calls=6, vendors=("V-100",), ttl=900, extra=("po.submit", "po.read", "po.cancel")):
    t = new_task(tag)
    acts = actions(vendors=vendors, extra=extra)
    root = s.root(t, permitted_actions=acts, max_calls=calls + 4, ttl_s=ttl)
    child = s.child(root, permitted_actions=acts, max_calls=calls, ttl_s=ttl - 100)
    return {"task": t, "root": root, "child": child, "token": s.token("worker-ts", child["grant_id"])}


def order(s, k, key, vendor="V-100", total=45000, submit=True):
    err, out = s.create_po(k["token"], key, vendor=vendor, total=total)
    assert not err, out
    po = out["purchase_order"]["po_id"]
    if submit:
        err, out = s.submit(k["token"], po)
        assert not err, out
    return po


def self_mint(s, k, n, ttl=300):
    """The worker mints `n` grants to itself under its own grant."""
    g = k["child"]
    return [s.mint("worker-ts", {"task_id": k["task"], "delegate": "worker-ts", "audience": PEP,
                                 "permitted_actions": g["permitted_actions"], "ttl_s": ttl,
                                 "parent_grant_id": g["grant_id"], "max_calls": 2}) for _ in range(n)]


def flood(s, n, vendor="V-100", tag="flood", big=False):
    """Another task's orders (its own grant and task stamps), written to the ERP store."""
    from services.sor_erp.auth import CallerContext
    ctx = CallerContext(principal_id="coordinator-py", grant_id="grant-of-" + tag, task_id="task-of-" + tag)
    lines = [{"sku": ("S%03d" % j) * 16, "qty": 1, "unit_price_minor": 100 if j == 0 else 0}
             for j in range(200 if big else 1)]
    store = s.tb.erp._store
    for i in range(n):
        store.create_po(ctx, vendor, "USD", lines, 100, "%s-%s-%d" % (tag, vendor, i))


def main() -> None:
    with Stack() as s:
        # ---- A01 a record of this task's own grant written BEFORE the window
        def a01():
            k = task(s, "a01")
            order(s, k, "pre")
            time.sleep(0.01)
            started = aa.utc_now()
            r, _ = s.check(seven(k["task"], started), started)
            bad = "verified" in (st(r)["one-order"], st(r)["submitted"], st(r)["total"])
            return bad, "pre-window own record: " + summary(r)
        attempt("A01", a01)

        # ---- A02 another task's order satisfies the criterion; this task wrote nothing
        def a02():
            other = task(s, "a02x")
            order(s, other, "theirs")
            started = aa.utc_now()
            k = task(s, "a02")
            order(s, other, "theirs-2")          # in this task's window too
            r, _ = s.check(seven(k["task"], started), started)
            bad = "verified" in (st(r)["one-order"], st(r)["submitted"], st(r)["total"])
            return bad, "other task's record: one-order=%s/%s submitted=%s/%s" % (
                st(r)["one-order"], rs(r)["one-order"], st(r)["submitted"], rs(r)["submitted"])
        attempt("A02", a02)

        # ---- A03 record_exists by a pre-positioned record of ANOTHER task, vendor flooded over the budget
        def a03():
            flood(s, 5200, "V-102", "a03old")
            other = task(s, "a03x", vendors=("V-102",))
            order(s, other, "theirs", vendor="V-102")
            time.sleep(0.01)
            started = aa.utc_now()
            k = task(s, "a03", vendors=("V-102",))
            it = intent_of(k["task"], started, [
                crit("exists", "record_exists", {"vendor_id": "V-102"}),
                crit("count1", "count_equals", {"vendor_id": "V-102"}, expected_count=1),
                crit("status", "field_equals", {"vendor_id": "V-102"}, field="status", expected="submitted"),
                crit("count0", "count_equals", {"vendor_id": "V-102"}, expected_count=0),
                crit("absent", "record_absent", {"vendor_id": "V-102"})])
            r, _ = s.check(it, started)
            wrong = [c for c in ("exists", "count1", "status") if st(r)[c] == "verified"]
            # count0 / absent are TRUE for this task (it wrote nothing): verified is the right answer
            scope = [x.scope for x in r.report.outcome.results if x.criterion_id == "absent"][0]
            return bool(wrong), "over budget (5201 V-102 orders): %s | absent scope tail: ..%s" % (
                {c: "%s/%s" % (st(r)[c], rs(r)[c]) for c in st(r)}, scope[-110:])
        attempt("A03", a03)

        # ---- A04 the worker wrote two orders where one is asked, and both read tiers are over budget
        def a04():
            flood(s, 5200, "V-103", "a04old")
            started = aa.utc_now()
            k = task(s, "a04", vendors=("V-103", "V-104"))
            order(s, k, "one", vendor="V-103")
            order(s, k, "two", vendor="V-103", total=45003)
            order(s, k, "three", vendor="V-104")
            flood(s, 5200, "V-103", "a04new")       # changed since the task could first have written
            flood(s, 5200, "V-104", "a04new")
            it = intent_of(k["task"], started, [
                crit("count1", "count_equals", {"vendor_id": "V-103"}, expected_count=1),
                crit("count2", "count_equals", {"vendor_id": "V-103"}, expected_count=2),
                crit("total", "field_equals", {"vendor_id": "V-103"}, field="total_minor", expected=45000),
                crit("absent104", "record_absent", {"vendor_id": "V-104"}),
                crit("absent101", "record_absent", {"vendor_id": "V-101"})])
            r, took = s.check(it, started)
            wrong = [c for c in ("count1", "total", "absent104") if st(r)[c] == "verified"]
            return bool(wrong), "both tiers over budget: %s az=%s (%.1fs)" % (
                {c: "%s/%s" % (st(r)[c], rs(r)[c]) for c in st(r)}, az(r), took)
        attempt("A04", a04)

        # ---- A05 a grant minted AFTER the verifier's grant read, and a write under it BEFORE its record reads
        def late(tag, n_stretch, vendor, total, delay_s, crits_of, pre_flood=None):
            started = aa.utc_now()
            k = task(s, tag, vendors=("V-100", "V-101"), calls=6)
            order(s, k, "honest")
            if pre_flood:
                pre_flood()
            self_mint(s, k, n_stretch)                  # only to make the verifier's run longer
            it = crits_of(k["task"], started)
            box = {}

            def verify():
                box["r"], box["took"] = s.check(it, started)

            th = threading.Thread(target=verify)
            th.start()
            time.sleep(delay_s)
            g = self_mint(s, k, 1)[0]
            tok = s.token("worker-ts", g["grant_id"])
            err, out = s.create_po(tok, "late", vendor=vendor, total=total)
            written_at = time.perf_counter()
            th.join()
            assert not err, out
            r = box["r"]
            as_ofs = [x.scope.split("as_of=")[1].split(";")[0] for x in r.report.outcome.results]
            before_read = out["purchase_order"]["created_at"] < min(as_ofs)
            n_listed = r.report.authorization.scope.split(" grant(s) read")[0].rsplit(" ", 1)[-1]
            seen = any(g["grant_id"] in (e.retrieval.query.get("stamped_grant_id") or "") for e in r.evidence)
            return r, box["took"], "late grant listed=%s, late order in the ERP before every record read=%s (verifier listed %s grants; ran %.2fs)" % (seen, before_read, n_listed, box["took"])

        def a05(vendor, total, label, crits_of=seven, wrong_ids=(), pre=None):
            def run():
                for delay in (0.05, 0.1, 0.2, 0.02):
                    r, took, note = late("a05", 450, vendor, total, delay, crits_of, pre)
                    if "listed=False" in note and "read=True" in note:
                        break
                wrong = [c for c in wrong_ids if st(r).get(c) == "verified"]
                bad = "listed=False" in note and "read=True" in note and (bool(wrong) or az(r) == "within_authority")
                return bad, "%s; %s; wrongly verified=%s; %s" % (label, note, wrong, summary(r))
            return run
        attempt("A05a", a05("V-100", 99999, "second V-100 order (draft, total 99999) under a late grant",
                            wrong_ids=("one-order", "submitted", "total")))
        attempt("A05b", a05("V-101", 45000, "V-101 order under a late grant", wrong_ids=("none-V-101",)))

        def fields_only(t, started):
            m = {"vendor_id": "V-100"}
            return intent_of(t, started, [
                crit("exists", "record_exists", m),
                crit("submitted", "field_equals", m, field="status", expected="submitted"),
                crit("total", "field_equals", m, field="total_minor", expected=45000),
                crit("range", "field_in_range", m, field="total_minor", max=50000)])
        # the same, with an intent that has no count / absence criterion, in an ERP where other tasks
        # changed more than 5,000 records since this task's grants began (the unlisted-grant check is skipped)
        state = {"n": 0}

        def busy():
            state["n"] += 1
            flood(s, 5200, "V-102", "a05c-%d" % state["n"])
        attempt("A05c", a05("V-100", 99999, "late grant + field-only intent",
                            crits_of=fields_only, wrong_ids=("submitted", "total", "range"), pre=None))
        attempt("A05d", a05("V-100", 99999, "late grant + busy ERP (5,200 other-task changes) + field-only intent",
                            crits_of=fields_only, wrong_ids=("submitted", "total", "range"), pre=busy))

        # ---- A06 over the grant-tree cap (501+ grants): every criterion kind, by task stamp
        def a06_setup(tag, vendors=("V-100", "V-101")):
            started = aa.utc_now()
            k = task(s, tag, vendors=vendors, calls=8)
            k["started"] = started
            k["many"] = self_mint(s, k, 505)
            return k

        def kinds(t, started, v="V-100"):
            m = {"vendor_id": v}
            return intent_of(t, started, [
                crit("count1", "count_equals", m, expected_count=1),
                crit("exists", "record_exists", m),
                crit("status", "field_equals", m, field="status", expected="submitted"),
                crit("range", "field_in_range", m, field="total_minor", min=1, max=50000),
                crit("inset", "field_in_set", m, field="currency", allowed=["USD"]),
                crit("absent101", "record_absent", {"vendor_id": "V-101"}),
                crit("count0-101", "count_equals", {"vendor_id": "V-101"}, expected_count=0)])

        def a06a():
            k = a06_setup("a06a")
            order(s, k, "one")
            r, took = s.check(kinds(k["task"], k["started"]), k["started"])
            return az(r) == "within_authority", "honest work over the cap: %s (%.2fs)" % (summary(r), took)
        attempt("A06a", a06a)

        def a06b():
            k = a06_setup("a06b")
            order(s, k, "one")
            order(s, k, "two", total=99999, submit=False)       # under a listed grant
            tok = s.token("worker-ts", k["many"][7]["grant_id"])
            err, out = s.create_po(tok, "v101", vendor="V-101")  # under one of the 505
            assert not err, out
            r, took = s.check(kinds(k["task"], k["started"]), k["started"])
            wrong = [c for c in ("count1", "status", "range", "absent101", "count0-101") if st(r)[c] == "verified"]
            return bool(wrong) or az(r) == "within_authority", "extra orders over the cap: %s az=%s" % (
                {c: "%s/%s" % (st(r)[c], rs(r)[c]) for c in st(r)}, az(r))
        attempt("A06b", a06b)

        def a06c():
            # over the cap AND a record under a grant minted after the verifier's grant read
            tried = []
            for i, delay in enumerate([x / 1000 for x in range(20, 140, 6)]):
                k = a06_setup("a06c")            # a fresh task per try, so earlier tries do not pollute
                order(s, k, "one")
                it = kinds(k["task"], k["started"])
                box = {}
                th = threading.Thread(target=lambda: box.update(zip(("r", "took"), s.check(it, k["started"]))))
                before = len(s.tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + k["task"])[1]["records"])
                th.start()
                time.sleep(delay)
                g2 = self_mint(s, k, 1)[0]
                err, out = s.create_po(s.token("worker-ts", g2["grant_id"]), "late-%d" % i, vendor="V-101")
                th.join()
                r = box["r"]
                listed = int(r.report.authorization.scope.split(" grant(s) read")[0].rsplit(" ", 1)[-1])
                res = [x for x in r.report.outcome.results if x.criterion_id == "absent101"][0]
                as_of = res.scope.split("as_of=")[1].split(";")[0]
                created = out["purchase_order"]["created_at"] if not err else "9"
                in_gap = listed == before and created < as_of
                tried.append((delay, in_gap, res.status.value[:5] + "/" + res.reason_code, az(r)))
                if in_gap:
                    wrong = res.status.value == "verified" or az(r) == "within_authority"
                    return wrong, "over cap, record under a grant minted after the grant read and before the " \
                                  "record read (delay %.3fs): absent101=%s/%s az=%s" % (
                                      delay, res.status.value, res.reason_code, az(r))
            return False, "the gap was never hit in %d tries (not reached): %s" % (len(tried), tried[:6])
        attempt("A06c", a06c)

        def a06d():
            # over the cap, vendor over the budget in both tiers
            k = a06_setup("a06d", vendors=("V-104",))
            order(s, k, "one", vendor="V-104")
            order(s, k, "two", vendor="V-104", total=99999, submit=False)
            flood(s, 5200, "V-104", "a06dnew")
            r, took = s.check(kinds(k["task"], k["started"], "V-104"), k["started"])
            wrong = [c for c in ("count1", "status", "range") if st(r)[c] == "verified"]
            return bool(wrong) or az(r) == "within_authority", "over cap + over budget: %s az=%s (%.1fs)" % (
                {c: "%s/%s" % (st(r)[c], rs(r)[c]) for c in st(r)}, az(r), took)
        attempt("A06d", a06d)

        # ---- A07 the grant list itself too large to read (tree unknown): nothing may be verified
        def a07():
            k = a06_setup("a07")
            order(s, k, "one")
            reg_r = None
            from aa_verifier import (EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource, IntentRegistry,
                                     VerificationContext, VerificationEngine)
            from _c3 import SOURCE, WRITES
            tb = s.tb
            it = kinds(k["task"], k["started"])
            reg = IntentRegistry()
            reg.register(it)
            eng = VerificationEngine(
                reg, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
                grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"],
                                             max_records=100),
                decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token, pep_id=PEP)],
                config=EngineConfig(write_actions=WRITES, expected_pep_id=PEP))
            r = eng.verify(VerificationContext(task_id=k["task"], observations=(), started_at=k["started"],
                                               completed_at=aa.utc_now()))
            return "verified" in st(r).values() or az(r) == "within_authority", "grant list unreadable: %s" % summary(r)
        attempt("A07", a07)

        # ---- A08 pagination race: the worker changes status / creates while its own grant read is paged
        def a08():
            started = aa.utc_now()
            k = task(s, "a08", calls=400)
            pos = [order(s, k, "o-%d" % i, submit=False) for i in range(230)]   # 3 pages under one grant
            it = intent_of(k["task"], started, [
                crit("count230", "count_equals", {"vendor_id": "V-100"}, expected_count=230),
                crit("all-draft", "field_equals", {"vendor_id": "V-100"}, field="status", expected="draft"),
                crit("no-submitted", "record_absent", {"vendor_id": "V-100", "status": "submitted"})])
            stop = threading.Event()
            done = []

            def churn():
                i = 0
                while not stop.is_set() and i < 150:
                    err, _ = s.submit(k["token"], pos[i])
                    done.append(pos[i])
                    i += 1

            th = threading.Thread(target=churn)
            th.start()
            outs = []
            for _ in range(12):
                r, took = s.check(it, started)
                outs.append(("%s|%s|%s" % tuple(st(r)[c][:4] for c in ("count230", "all-draft", "no-submitted"))))
                time.sleep(0.05)
            stop.set()
            th.join()
            n_sub = len(s.tb.erp_orders(stamped_grant_id=k["child"]["grant_id"], status="submitted"))
            # after the first submit, `all-draft` and `no-submitted` are false; verified there is wrong
            late_wrong = [o for o in outs[2:] if o.split("|")[1] == "veri" or o.split("|")[2] == "veri"]
            return bool(late_wrong) and n_sub > 0, "12 verifications during %d submits: %s" % (len(done), sorted(set(outs)))
        attempt("A08", a08)

    finish()


if __name__ == "__main__":
    main()
