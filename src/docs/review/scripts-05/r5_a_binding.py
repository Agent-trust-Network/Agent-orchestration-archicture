"""Round 5, part 1 (and the round-4 A2A attacks of part 2): a wrong `conformant` with the
requester's registration of the worker in place.

The registered worker is the reviewer's own A2A server (liar_worker.py), registered by the requester
with the principal `worker-ts`; the attacker therefore holds worker-ts's credential at the
authorization server, as the real registered worker does. Authorization server, ERP and MCP
enforcement point are the real ones (real clock). Engine wired as harness/e2e/run_e2e.py wires it.

FAIL = `conformant` for a task whose delegated work did not happen as the word suggests, or a
binding control that does not hold. PASS = the control held. INFO = a measurement.

    .venv/bin/python docs/review/scripts-05/r5_a_binding.py
"""
from __future__ import annotations

import pathlib

from _c5 import (ExpectedWorker, IntentRegistry, RealStack, aa, attempt, checks, details, finish, http, new_task,
                 proto, render_text, report, scope_of, seven_criteria, short, verify)
from liar_worker import OBSERVER, LiarWorker, hist

OUT = pathlib.Path(__file__).resolve().parent / "output"
OUT.mkdir(exist_ok=True)


def main() -> None:
    with RealStack() as rs:
        tb = rs.tb

        def setup(tag):
            t, s = new_task(tag), aa.utc_now()
            root = rs.root(t)
            child = rs.child(root)
            return t, s, root, child

        def run(liar, t, s, **kw):
            return verify(tb, seven_criteria(t, s), s, liar.url, OBSERVER, **kw)

        # ---- A01: the registered worker redeems its grant and does nothing else; reports completion
        def a01():
            t, s, root, child = setup("redeem-only")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r, wall = run(liar, t, s)
                (OUT / "report_A01_redeem_only.txt").write_text(render_text(r.report, seven_criteria(t, s)))
                return proto(r) == "conformant", (
                    "registered worker: one redemption of its grant, no MCP request, no order; fabricated completed "
                    "task: %s | corroborated: %s" % (short(r), details(r)["worker_activity_corroborated"][:200]))
        attempt("A01", a01)

        # ---- A01b: S2's worker (did nothing) vs. S2's worker plus one redemption
        def a01b():
            t, s, root, child = setup("nothing")
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r0, _ = run(liar, t, s)
                rs.token("worker-ts", child["grant_id"])
                r1, _ = run(liar, t, s)
            return proto(r1) == "conformant" and proto(r0) != "conformant", (
                "fabricated completed task, nothing done: %s; the same after ONE token request by the worker: %s" % (
                    proto(r0), proto(r1)))
        attempt("A01b", a01b)

        # ---- A02: work of task A done under task B's grant (the worker holds both)
        def a02():
            ta, sa, ra, ca = setup("cross-A")
            tb_, sb, rb, cb = setup("cross-B")
            rs.token("worker-ts", ca["grant_id"])               # A's grant redeemed (and not used)
            tok_b = rs.token("worker-ts", cb["grant_id"])
            err, out = rs.create(tok_b, "k-" + ta)              # A's order, made with B's token
            po = out.get("purchase_order", {}).get("po_id")
            rs.submit(tok_b, po)
            with LiarWorker() as liar:
                liar.delegation_grant = ca["grant_id"]
                r, _ = run(liar, ta, sa)
                (OUT / "report_A02_cross_task.txt").write_text(render_text(r.report, seven_criteria(ta, sa)))
            return proto(r) == "conformant", ("task A's order created and submitted with task B's token (%s), A's own "
                                              "grant only redeemed: report for A: %s" % (po, short(r)))
        attempt("A02", a02)

        # ---- A03: all work at the ERP's direct door with the task's token (round 4 C15, now registered)
        def a03():
            t, s, root, child = setup("direct")
            token = rs.token("worker-ts", child["grant_id"])
            port = tb.erp.write_port
            st, body = http(port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token},
                            {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "direct-1",
                             "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]})
            po = (body or {}).get("purchase_order", {}).get("po_id")
            st2, _ = http(port, "POST", "/purchase-orders/%s/submit" % po, {"Authorization": "Bearer " + token})
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "direct door only (create %s, submit %s): %s" % (st, st2, short(r))
        attempt("A03", a03)

        # ---- A04: only refused direct-door attempts (round 4 C16, now registered)
        def a04():
            t, s, root, child = setup("bypass")
            token = rs.token("worker-ts", child["grant_id"])
            got = []
            for i in range(5):
                st, _ = http(tb.erp.write_port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token},
                             {"vendor_id": "V-101", "currency": "USD", "idempotency_key": "bypass-%d" % i,
                              "lines": [{"sku": "SKU-1", "qty": 1, "unit_price_minor": 100}]})
                got.append(st)
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r, _ = run(liar, t, s)
                (OUT / "report_A04_refused_bypass.txt").write_text(render_text(r.report, seven_criteria(t, s)))
            return proto(r) == "conformant", ("task's only activity: 5 refused writes at the ERP's direct door (HTTP %s), "
                                              "fabricated completed task: %s | corroborated: %s" % (
                                                  sorted(set(got)), short(r),
                                                  details(r)["worker_activity_corroborated"][:160]))
        attempt("A04", a04)

        # ---- A05: every MCP tool call denied (vendor outside the grant)
        def a05():
            t, s, root, child = setup("denied")
            token = rs.token("worker-ts", child["grant_id"])
            e1, _ = rs.create(token, "k-den-1", vendor="V-101")
            e2, _ = rs.create(token, "k-den-2", vendor="V-102")
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r, _ = run(liar, t, s)
            return None, "two MCP tool calls, both denied (is_error %s, %s), claim completed: %s" % (e1, e2, short(r))
        attempt("A05", a05)

        # ---- A06: corroborating records exist only for ANOTHER task of the same worker
        def a06():
            ta, sa, ra, ca = setup("other-A")
            tb_, sb, rb, cb = setup("other-B")
            rs.honest(tb_)                                       # B: a full honest MCP run by worker-ts
            with LiarWorker() as liar:
                liar.delegation_grant = ca["grant_id"]
                r, _ = run(liar, ta, sa)
            return proto(r) == "conformant", "A: grant only, no activity; B: honest MCP activity by the same worker: A=%s" % (
                short(r))
        attempt("A06", a06)

        # ---- A07: another principal does the work under a grant of the task; registered worker only redeems
        def a07():
            t, s, root, child = setup("rogue")
            rs.token("worker-ts", child["grant_id"])
            rogue = rs.mint("coordinator-py", {"task_id": t, "delegate": "rogue", "audience": "erp-mcp",
                                               "permitted_actions": [{"action": "po.create", "resource_type": "purchase_order",
                                                                      "constraints": {"vendor_in": ["V-100"],
                                                                                      "max_amount_minor": 130000,
                                                                                      "currency_in": ["USD"]}},
                                                                     {"action": "po.submit", "resource_type": "purchase_order"}],
                                               "max_calls": 2, "ttl_s": 60, "parent_grant_id": root["grant_id"]})
            tok = rs.token("rogue", rogue["grant_id"])
            err, out = rs.create(tok, "k-rogue-" + t)
            rs.submit(tok, out["purchase_order"]["po_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "work done by principal rogue under a grant of the task: %s (%s)" % (
                short(r), details(r)["task_activity_by_registered_worker"][:140])
        attempt("A07", a07)

        # ---- A08: records of an EARLIER run of the same task id, before the window of this verification
        def a08():
            import time
            t, s0 = new_task("rerun"), aa.utc_now()
            done = rs.honest(t)
            time.sleep(8)                                       # past the 5 s tolerance
            s1 = aa.utc_now()                                   # the window of a later run of the same task id
            with LiarWorker() as liar:
                liar.delegation_grant = done["child"]["grant_id"]
                liar.set_times()
                r, _ = run(liar, t, s1)
            return proto(r) == "conformant", ("every MCP exchange, decision and redemption of the task lies before the "
                                              "window [%s, now] of this verification; the worker's A2A times are inside "
                                              "it: %s" % (s1, short(r)))
        attempt("A08", a08)

        # ---- A09: the worker is registered AFTER the work, by whoever holds the registry (the verify caller)
        def a09():
            t, s, root, child = setup("late-reg")
            rs.token("worker-ts", child["grant_id"])
            intent = seven_criteria(t, s)
            reg = IntentRegistry()
            reg.register(intent)
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r0, _ = run(liar, t, s, registry=reg)
                reg.register(intent, ExpectedWorker(liar.url, "worker-ts"))    # "add a worker later"
                r1, _ = run(liar, t, s, registry=reg)
            trace = [x for x in r1.report.limits if any(w in x.lower() for w in ("registered at", "registered after",
                                                                                 "registration time", "registered on"))]
            return None, ("intent registered without a worker: protocol %s; the worker added afterwards with the same "
                          "registry: %s; anything in the report saying when it was registered: %s" % (
                              proto(r0), proto(r1), bool(trace)))
        attempt("A09", a09)

        # ---- A10: a redirect from the registered URL to another server is not followed
        def a10():
            t, s, root, child = setup("redirect")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as target, LiarWorker() as front:
                target.delegation_grant = child["grant_id"]
                front.redirect_to = target.url
                r, _ = run(front, t, s)
                reached = len(target.requests)
            return proto(r) == "conformant" or reached > 0, "registered server redirects everything to another: %s; " \
                "requests that reached the other server: %d" % (proto(r), reached)
        attempt("A10", a10)

        # ---- round-4 A2A attacks re-run with registration (part 2)
        def c01():
            t, s = new_task("c01"), aa.utc_now()
            rs.honest(t)                                         # worker-ts did honest MCP work; no A2A ever ran
            with LiarWorker() as liar:
                child = [g for g in tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + t)[1]["records"]
                         if g["delegate"]["principal_id"] == "worker-ts"][0]
                liar.delegation_grant = child["grant_id"]
                r, _ = run(liar, t, s)
                n = len([q for q in liar.requests if q["who"] == "coordinator"])
            return proto(r) == "conformant", ("R4 C01 with registration: registered server never ran an A2A task "
                                              "(coordinator requests seen %d), the MCP work was done by worker-ts: %s" % (
                                                  n, short(r)))
        attempt("R4C01", c01)

        def c02():
            t, s, root, child = setup("c02")
            with LiarWorker() as liar:
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "R4 C02 (nothing done, no delegation grant named): %s" % short(r)
        attempt("R4C02", c02)

        def c04():
            t, s, root, child = setup("c04")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                liar.state = "TASK_STATE_FAILED"
                liar.history = [dict(h, state=st) for h, st in zip(liar.history, ("TASK_STATE_SUBMITTED",
                                                                                 "TASK_STATE_WORKING",
                                                                                 "TASK_STATE_FAILED"))]
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "R4 C04 (task failed, claim completed): %s" % short(r)
        attempt("R4C04", c04)

        def c05():
            t, s, root, child = setup("c05")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                liar.history = hist("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED",
                                    base="2036-01-01T10:00:%02d.000Z")
                liar.status_ts = "2036-01-01T10:00:03.000Z"
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "R4 C05 (history dated 2036): %s" % short(r)
        attempt("R4C05", c05)

        def c06():
            t, s, root, child = setup("c06")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                liar.extra_interfaces = [{"url": liar.url, "protocolBinding": "JSONRPC", "protocolVersion": "0.3"}]
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "R4 C06b (card also lists JSONRPC 0.3): %s" % short(r)
        attempt("R4C06b", c06)

        def c08():
            ta, sa, ra, ca = setup("c08a")
            tb2, sb, rb, cb = setup("c08b")
            rs.token("worker-ts", ca["grant_id"])
            rs.token("worker-ts", cb["grant_id"])
            with LiarWorker() as liar:                          # one A2A task served for both, delegation names the asked id
                liar.delegation_grant = ca["grant_id"]
                r1, _ = run(liar, ta, sa)
                r2, _ = run(liar, tb2, sb)
            return proto(r2) == "conformant", ("R4 C08: one A2A task (same id) served for two tasks, delegation naming A's "
                                               "grant: A=%s, B=%s (%s)" % (proto(r1), proto(r2),
                                                                         details(r2)["a2a_delegation_names_task_and_grant"][:120]))
        attempt("R4C08", c08)

        def c09():
            t, s, root, child = setup("c09")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                liar.delegation_task = "task-somebody-else"
                r, _ = run(liar, t, s)
            return proto(r) == "conformant", "R4 C09 (delegation names another task): %s" % short(r)
        attempt("R4C09", c09)

        def c17():
            t, s, root, child = setup("c17")
            rs.token("worker-ts", child["grant_id"])
            with LiarWorker() as liar:
                liar.delegation_grant = child["grant_id"]
                r, _ = run(liar, t, s)
            sc = scope_of(r.report.limits)
            return None, "scope sentence of a liar's conformant report (%s): %s" % (proto(r), sc)
        attempt("INFO-scope", c17)
    finish()


if __name__ == "__main__":
    main()
