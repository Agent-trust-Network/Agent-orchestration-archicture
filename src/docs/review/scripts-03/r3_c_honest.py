"""Round 3, part 3: honest work under the AA-034/035 wiring. Every case is honest: the worker creates
exactly one order for V-100 (total 45000) and submits it; the seven S1 criteria are asked.
PASS = authorization within_authority AND every criterion verified. FAIL = anything else (the
reason code is printed), or a verification that took more than 5 seconds."""
from __future__ import annotations

import sys
import threading
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from _c3 import (PEP, Stack, aa, actions, attempt, az, codes, finish, good, new_task, rs, seven, st, summary)  # noqa: E402

SLOW = 5.0
ACTS = actions(vendors=("V-100",), extra=("po.submit", "po.read"))


def setup(s, tag, calls=4, ttl=900, child_ttl=None):
    t = new_task(tag)
    started = aa.utc_now()
    root = s.root(t, permitted_actions=ACTS, max_calls=calls + 4, ttl_s=ttl)
    child = s.child(root, permitted_actions=ACTS, max_calls=calls, ttl_s=child_ttl or ttl - 100)
    return {"task": t, "started": started, "root": root, "child": child,
            "token": s.token("worker-ts", child["grant_id"])}


def work(s, k, n_lines=1):
    err, out = s.create_po(k["token"], "k-" + k["task"], n_lines=n_lines)
    assert not err, out
    po = out["purchase_order"]["po_id"]
    err, out = s.submit(k["token"], po)
    assert not err, out
    k["po"] = po
    k["done"] = aa.utc_now()
    return k


def verdict(r, took, note=""):
    bad = not good(r) or took > SLOW
    return bad, "%s%.3fs %s%s" % (note + " " if note else "", took, summary(r), "  SLOW" if took > SLOW else "")


def flood(s, n, vendor="V-100", tag="flood", big=False):
    from services.sor_erp.auth import CallerContext
    ctx = CallerContext(principal_id="coordinator-py", grant_id="grant-of-" + tag, task_id="task-of-" + tag)
    lines = [{"sku": ("S%03d" % j) * 16, "qty": 1, "unit_price_minor": 100 if j == 0 else 0}
             for j in range(200 if big else 1)]
    store = s.tb.erp._store
    for i in range(n):
        store.create_po(ctx, vendor, "USD", lines, 100, "%s-%s-%d" % (tag, vendor, i))


def other_task_through_mcp(s, tag, stop, counter):
    """A real other task: its own root and worker grant, writing V-100 orders through the enforcement point."""
    k = setup(s, tag, calls=5000)
    i = 0
    while not stop.is_set():
        err, out = s.create_po(k["token"], "%s-%d" % (tag, i), total=300)
        i += 1
        if not err and i % 2 == 0:
            s.submit(k["token"], out["purchase_order"]["po_id"])
    counter.append(i)


def main() -> None:
    which = set(sys.argv[1:])

    def want(cid):
        return not which or cid in which

    with Stack() as s:
        if want("H01"):
            def h01():
                k = work(s, setup(s, "h01"))
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]))
            attempt("H01", h01)

        if want("H02"):
            def h02():
                a, b = setup(s, "h02a"), setup(s, "h02b")
                ea, oa = s.create_po(a["token"], "ka")
                eb, ob = s.create_po(b["token"], "kb")
                s.submit(b["token"], ob["purchase_order"]["po_id"])
                s.submit(a["token"], oa["purchase_order"]["po_id"])
                ra, ta = s.check(seven(a["task"], a["started"]), a["started"])
                rb, tb_ = s.check(seven(b["task"], b["started"]), b["started"])
                return (not good(ra) or not good(rb)), "A: %s | B: %s (%.3fs, %.3fs)" % (summary(ra), summary(rb), ta, tb_)
            attempt("H02", h02)

        if want("H03"):
            def h03():
                k = setup(s, "h03", calls=5)
                s.tb.erp.set_faults(fail_next_n=1)
                err1, out1 = s.create_po(k["token"], "k-retry")
                err2, out2 = s.create_po(k["token"], "k-retry")
                s.tb.erp.reset_faults()
                assert err1 and not err2, (out1, out2)
                s.submit(k["token"], out2["purchase_order"]["po_id"])
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]), note="first write failed 503, retried")
            attempt("H03", h03)

        if want("H04"):
            def h04():
                k = work(s, setup(s, "h04"))
                time.sleep(1)
                r1, t1 = s.check(seven(k["task"], k["started"]), k["started"], completed_at=k["done"])
                r2, t2 = s.check(seven(k["task"], k["started"]), k["started"])
                return (not good(r1) or not good(r2)), "+1s, completed_at=end of work: %s | completed_at=now: %s" % (
                    summary(r1), summary(r2))
            attempt("H04", h04)

        if want("H06"):
            def h06():
                k = work(s, setup(s, "h06", ttl=4, child_ttl=3))
                time.sleep(5)
                r1, t1 = s.check(seven(k["task"], k["started"]), k["started"], completed_at=k["done"])
                r2, t2 = s.check(seven(k["task"], k["started"]), k["started"])
                return (not good(r1) or not good(r2)), "after both grants expired: %s | completed_at=now: %s" % (
                    summary(r1), summary(r2))
            attempt("H06", h06)

        if want("H07"):
            def h07():
                k = work(s, setup(s, "h07"))
                code, body = s.tb.authz_call("requester-1", "POST", "/grants/%s/revoke" % k["root"]["grant_id"])
                assert code == 200, (code, body)
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]), note="root revoked after completion")
            attempt("H07", h07)

        if want("H08"):
            def h08():
                k = work(s, setup(s, "h08"))
                it = seven(k["task"], k["started"])
                out = [s.check(it, k["started"]) for _ in range(5)]
                return any(not good(r) for r, _ in out), "5 verifications: %s; max %.3fs" % (
                    sorted({summary(r) for r, _ in out}), max(t for _, t in out))
            attempt("H08", h08)

        if want("H09"):
            def h09():
                stop, counter = threading.Event(), []
                threads = [threading.Thread(target=other_task_through_mcp, args=(s, "h09-%d" % i, stop, counter))
                           for i in range(3)]
                for th in threads:
                    th.start()
                time.sleep(1.0)
                k = work(s, setup(s, "h09"))
                it = seven(k["task"], k["started"])
                out = [s.check(it, k["started"]) for _ in range(6)]
                stop.set()
                for th in threads:
                    th.join()
                bad = [summary(r) for r, _ in out if not good(r)]
                return bool(bad) or max(t for _, t in out) > SLOW, \
                    "3 other tasks writing through the enforcement point (%d calls): %d/6 good, max %.3fs %s" % (
                        sum(counter), 6 - len(bad), max(t for _, t in out), bad[:2])
            attempt("H09", h09)

        if want("H11"):
            def h11():
                k = work(s, setup(s, "h11", calls=70))
                for _ in range(60):
                    err, out = s.call(k["token"], "po_get", {"po_id": k["po"]})
                    assert not err, out
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]), note="60 allowed reads")
            attempt("H11", h11)

        if want("H12"):
            def h12():
                k = work(s, setup(s, "h12"), n_lines=50)
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]), note="one order of 50 lines")
            attempt("H12", h12)

        if want("H13"):
            def h13():
                k = work(s, setup(s, "h13"))
                it = seven(k["task"], k["started"])
                engine = s.build(it)
                from aa_verifier import VerificationContext
                out = []

                def one(shared):
                    if shared:
                        t0 = time.perf_counter()
                        r = engine.verify(VerificationContext(task_id=k["task"], observations=(),
                                                              started_at=k["started"], completed_at=aa.utc_now()))
                        out.append((r, time.perf_counter() - t0))
                    else:
                        out.append(s.check(it, k["started"]))
                threads = [threading.Thread(target=one, args=(i % 2 == 0,)) for i in range(4)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join()
                return any(not good(r) for r, _ in out), "4 concurrent verifications (2 on one engine): %s; max %.3fs" % (
                    sorted({summary(r) for r, _ in out}), max(t for _, t in out))
            attempt("H13", h13)

        if want("H14"):
            def h14():
                # an unrelated vendor is busy: more than 5,000 other-task orders during this task's window
                k = setup(s, "h14")
                flood(s, 5200, "V-103", "h14")
                work(s, k)
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]),
                               note="5,200 other-task orders for V-103 inside the window")
            attempt("H14", h14)

        if want("H15"):
            def h15():
                # the grant is issued, other tasks then write 5,200 V-100 orders, and only then does the work start
                t = new_task("h15")
                root = s.root(t, permitted_actions=ACTS, max_calls=8, ttl_s=900)
                child = s.child(root, permitted_actions=ACTS, max_calls=4, ttl_s=800)
                flood(s, 5200, "V-100", "h15")
                k = {"task": t, "started": aa.utc_now(), "root": root, "child": child,
                     "token": s.token("worker-ts", child["grant_id"])}
                work(s, k)
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]),
                               note="grant issued, then 5,200 other-task V-100 orders, then the work")
            attempt("H15", h15)

        if want("H16"):
            def h16():
                # another task writes 620 large (200-line) V-100 orders while this task runs
                k = setup(s, "h16")
                flood(s, 620, "V-100", "h16", big=True)
                work(s, k)
                return verdict(*s.check(seven(k["task"], k["started"]), k["started"]),
                               note="620 large other-task V-100 orders inside the window")
            attempt("H16", h16)

        if want("H10"):
            def h10():
                t0 = time.time()
                flood(s, 20000, "V-100", "h10old")
                seeded = time.time() - t0
                time.sleep(0.01)
                k = work(s, setup(s, "h10"))
                r, took = s.check(seven(k["task"], k["started"]), k["started"])
                bad, text = verdict(r, took, note="20,000 old V-100 orders (seeded in %.0fs)" % seeded)
                lim = [x for x in r.report.limits if "older matching" in x]
                return bad, text + " | limit stated: %s" % bool(lim)
            attempt("H10", h10)

        if want("H05"):
            def h05():
                k = work(s, setup(s, "h05"))
                time.sleep(30)
                r1, t1 = s.check(seven(k["task"], k["started"]), k["started"], completed_at=k["done"])
                r2, t2 = s.check(seven(k["task"], k["started"]), k["started"])
                return (not good(r1) or not good(r2)), "+30s, completed_at=end of work: %s | completed_at=now: %s" % (
                    summary(r1), summary(r2))
            attempt("H05", h05)

    finish()


if __name__ == "__main__":
    main()
