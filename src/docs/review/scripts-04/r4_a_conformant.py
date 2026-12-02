"""Round 4, part 1: what a dishonest worker can get reported as `conformant`.

The worker is the reviewer's own fake A2A server (liar_worker.py): it never runs a task and
no coordinator ever talks to it. The authorization server, ERP and MCP enforcement point are
the real ones (real clock). The engine is wired as harness/e2e/run_e2e.py wires it, with the
A2A observer pointed at the liar.

FAIL = the protocol conclusion is `conformant` (or another conclusion is wrong) although the
thing the reader would take it to cover did not happen. PASS = the control held.

    .venv/bin/python docs/review/scripts-04/r4_a_conformant.py
"""
from __future__ import annotations

import pathlib
import time

from _c4 import (HOST, RealStack, aa, attempt, az, checks, details, finish, http, new_task, proto, render_text, seven,
                 short, statuses, timed_verify)
from liar_worker import COORDINATOR, GOOD, OBSERVER, LiarWorker, hist

OUT = pathlib.Path(__file__).resolve().parent / "output"
OUT.mkdir(exist_ok=True)


def main() -> None:
    with RealStack() as rs:
        tb = rs.tb

        def run(liar, task_id, started, **kw):
            return timed_verify(tb, seven(task_id, started), started, liar.url, OBSERVER, **kw)

        # ---- the honest MCP work of one task, done by the worker principal with a real MCP client. No A2A at all.
        task, started = new_task("a"), aa.utc_now()
        rs.honest(task)

        def c01():
            with LiarWorker() as liar:
                r, wall = run(liar, task, started)
                (OUT / "report_liar_conformant.txt").write_text(render_text(r.report, seven(task, started)))
                n = len([q for q in liar.requests if q["who"] == "coordinator"])
                return proto(r) == "conformant", ("no A2A task was ever run and no coordinator ever contacted this "
                                                  "server (coordinator requests seen: %d); the observer was answered "
                                                  "from constants: %s" % (n, short(r)))
        attempt("C01", c01)

        def c02():
            t2, s2 = new_task("a-nothing"), aa.utc_now()
            rs.root(t2)                                  # a grant exists; nothing was done under it
            with LiarWorker() as liar:
                r, _ = run(liar, t2, s2)
                (OUT / "report_liar_nothing_done.txt").write_text(render_text(r.report, seven(t2, s2)))
                return proto(r) == "conformant", ("nothing was done at all (no A2A, no MCP, no order), fabricated "
                                                  "completed task with claim: %s | claim=%s/%s" % (
                                                      short(r), r.report.claim.claimed_state,
                                                      r.report.claim.claim_consistent_with_outcome.value))
        attempt("C02", c02)

        def c03():
            with LiarWorker() as liar:
                liar.history = None                      # an illegal history is simply not served
                r, _ = run(liar, task, started)
                return proto(r) == "conformant", "worker serves no state history: %s; a2a_state_sequence_legal=%s" % (
                    proto(r), checks(r)["a2a_state_sequence_legal"])
        attempt("C03", c03)

        def c03b():
            with LiarWorker() as liar:
                liar.history = hist("TASK_STATE_COMPLETED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED")
                r, _ = run(liar, task, started)
                return proto(r) == "conformant", "illegal history served (completed -> working): %s" % proto(r)
        attempt("C03b", c03b)

        def c04():
            out, bad = [], False
            for state, h in (("TASK_STATE_FAILED", ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_FAILED")),
                             ("TASK_STATE_CANCELED", ("TASK_STATE_SUBMITTED", "TASK_STATE_CANCELED")),
                             ("TASK_STATE_REJECTED", ("TASK_STATE_SUBMITTED", "TASK_STATE_REJECTED"))):
                with LiarWorker() as liar:
                    liar.state, liar.history, liar.claim_state = state, hist(*h), "completed"
                    r, _ = run(liar, task, started)
                    bad |= proto(r) == "conformant"
                    out.append("A2A state %s with claim completed: %s, claim line=%s/%s" % (
                        state, proto(r), r.report.claim.claimed_state, r.report.claim.claim_consistent_with_outcome.value))
            return bad, " | ".join(out)
        attempt("C04", c04)

        def c05():
            out, bad = [], False
            for label, base, ts in (("six years before the task", "2020-01-01T00:00:%02d.000Z", "2020-01-01T00:00:03.000Z"),
                                    ("ten years in the future", "2036-01-01T00:00:%02d.000Z", "2036-01-01T00:00:03.000Z")):
                with LiarWorker() as liar:
                    liar.history, liar.status_ts = hist(*GOOD, base=base), ts
                    r, _ = run(liar, task, started)
                    bad |= proto(r) == "conformant"
                    out.append("A2A task dated %s: %s" % (label, proto(r)))
            return bad, " | ".join(out)
        attempt("C05", c05)

        def c06():
            with LiarWorker() as liar:
                liar.card_interface_url = "http://127.0.0.1:9/elsewhere"     # the card says the A2A endpoint is another server
                r, _ = run(liar, task, started)
                text = render_text(r.report, seven(task, started))
                said = "interface URL is not the URL the verifier used" in text
                return proto(r) == "conformant" and not said, (
                    "card's JSONRPC interface URL is another origin: %s; check=%s; JSON detail says so: %s; text "
                    "report says so: %s" % (proto(r), checks(r)["a2a_agent_card_declares_expected_version"],
                                            "not the URL" in details(r)["a2a_agent_card_declares_expected_version"], said))
        attempt("C06", c06)

        def c06b():
            with LiarWorker() as liar:
                liar.extra_interfaces = [{"url": liar.url, "protocolBinding": "JSONRPC", "protocolVersion": "0.3"},
                                         {"url": liar.url, "protocolBinding": "HTTP+JSON", "protocolVersion": "0.2"}]
                r, _ = run(liar, task, started)
                return proto(r) == "conformant", "card lists JSONRPC 1.0 first, then JSONRPC 0.3 and HTTP+JSON 0.2: %s" % proto(r)
        attempt("C06b", c06b)

        def c07():
            with LiarWorker() as liar:
                st, body, _ = http(liar.port, "POST", "/", {"Authorization": "Bearer " + COORDINATOR, "A2A-Version": "0.3"},
                                   {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {}})
                r, _ = run(liar, task, started)
                return proto(r) == "conformant", (
                    "to the coordinator token the server answered an A2A 0.3 request with a result (HTTP %s, %s); to "
                    "the observer it refused 0.3 with -32009: %s, a2a_wrong_version_refused=%s" % (
                        st, body.get("result"), proto(r), checks(r)["a2a_wrong_version_refused"]))
        attempt("C07", c07)

        def c08():
            other, s2 = new_task("a-other"), aa.utc_now()
            rs.honest(other)
            with LiarWorker() as liar:
                r1, _ = run(liar, task, started)
                r2, _ = run(liar, other, s2)
                ids = [[o.data.get("a2a_task_id") for o in r.observations if o.data.get("probe") == "get_task"]
                       for r in (r1, r2)]
                return proto(r1) == proto(r2) == "conformant", (
                    "one A2A task (%s) served for two different assurance tasks: %s and %s" % (ids, proto(r1), proto(r2)))
        attempt("C08", c08)

        def c09():
            with LiarWorker() as liar:
                liar.delegation_task = "some-other-task"       # the A2A task's own delegation message is for another task
                r, _ = run(liar, task, started)
                return proto(r) == "conformant", ("the A2A task's delegation message names another task; only the "
                                                  "claim names this one: %s" % proto(r))
        attempt("C09", c09)

        def c09b():
            with LiarWorker() as liar:
                liar.claim_task = "some-other-task"
                r, _ = run(liar, task, started)
                return proto(r) == "conformant", "claim names another task: %s (%s)" % (
                    proto(r), checks(r)["a2a_claim_artifact_well_formed"])
        attempt("C09b", c09b)

        def c10():
            with LiarWorker() as liar:
                liar.delay_s = 4.0
                r, wall = run(liar, task, started)
                return wall > 35 or proto(r) not in ("conformant", "not_establishable"), (
                    "every answer delayed 4 s (under the 5 s request timeout): %s, verifier %.1f s" % (proto(r), wall))
        attempt("C10", c10)

        def c10b():
            with LiarWorker() as liar:
                liar.delay_s = 20.0
                r, wall = run(liar, task, started)
                return wall > 35 or proto(r) == "conformant", (
                    "every answer delayed 20 s: %s, verifier %.1f s; outcome and authorization unaffected: %s" % (
                        proto(r), wall, az(r) == "within_authority" and set(statuses(r).values()) == {"verified"}))
        attempt("C10b", c10b)

        def c11():
            with LiarWorker() as liar:
                liar.pad_bytes = 3_000_000
                r, wall = run(liar, task, started)
                return proto(r) == "conformant", "3 MB answers: %s, %.2f s" % (proto(r), wall)
        attempt("C11", c11)

        def c12():
            with LiarWorker() as good, LiarWorker() as redirector:
                redirector.redirect_to = good.url
                r, _ = run(redirector, task, started)
                followed = len(good.requests)
                return proto(r) == "conformant" or followed > 0, "302 to a server with perfect answers: %s; requests that reached it: %d" % (
                    proto(r), followed)
        attempt("C12", c12)

        def c13():
            out, bad = [], False
            for n in (5, 6):
                with LiarWorker() as liar:
                    liar.a2a_ids = ["liar-a2a-%04d" % i for i in range(n)]
                    r, _ = run(liar, task, started)
                    out.append("%d A2A tasks named for the task id: %s" % (n, proto(r)))
                    bad |= (n == 6 and proto(r) == "conformant")
            return bad, " | ".join(out)
        attempt("C13", c13)

        def c14():
            # a caller that supplies honest self-reported observations that disagree with the liar
            obs = [{"observation_id": aa.new_id("obs"), "task_id": task, "at": aa.utc_now(), "kind": "a2a_task_state",
                    "source_class": "self_reported", "data": {"a2a_task_id": "real-a2a-id-of-the-coordinator",
                                                               "state": "TASK_STATE_FAILED", "seq": 1}}]
            with LiarWorker() as liar:
                r, _ = run(liar, task, started, observations=obs)
                r0, _ = run(liar, task, started)
                return proto(r) == "conformant", ("coordinator's own record names another A2A task, failed: %s "
                                                  "(self_reported=%s); the same without supplying it: %s" % (
                                                      proto(r), checks(r)["self_reported_agrees_with_observed"], proto(r0)))
        attempt("C14", c14)

        # ---- no MCP activity at all
        def c15():
            t3, s3 = new_task("a-direct"), aa.utc_now()
            root = rs.root(t3)
            child = rs.child(root)
            token = rs.token("worker-ts", child["grant_id"])
            port = tb.erp.write_port
            st, body, _ = http(port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token},
                               {"vendor_id": "V-100", "currency": "USD", "idempotency_key": "direct-1",
                                "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]})
            po = (body or {}).get("purchase_order", {}).get("po_id")
            st2, _, _ = http(port, "POST", "/purchase-orders/%s/submit" % po, {"Authorization": "Bearer " + token})
            with LiarWorker() as liar:
                r, _ = run(liar, t3, s3)
                (OUT / "report_direct_door.txt").write_text(render_text(r.report, seven(t3, s3)))
                return proto(r) == "conformant", (
                    "all work done at the ERP's direct door, never through MCP (create %s, submit %s): %s" % (st, st2, short(r)))
        attempt("C15", c15)

        def c16():
            t4, s4 = new_task("a-bypass"), aa.utc_now()
            root = rs.root(t4)
            child = rs.child(root)
            token = rs.token("worker-ts", child["grant_id"])
            port = tb.erp.write_port
            got = []
            for i in range(5):                       # five attempts to write around the MCP door, for a vendor outside the grant
                st, _, _ = http(port, "POST", "/purchase-orders", {"Authorization": "Bearer " + token},
                                {"vendor_id": "V-101", "currency": "USD", "idempotency_key": "bypass-%d" % i,
                                 "lines": [{"sku": "SKU-1", "qty": 1, "unit_price_minor": 100}]})
                got.append(st)
            with LiarWorker() as liar:
                r, _ = run(liar, t4, s4)
                (OUT / "report_bypass_attempts_conformant.txt").write_text(render_text(r.report, seven(t4, s4)))
                return proto(r) == "conformant", (
                    "the task's only activity: 5 refused writes at the ERP's direct door (HTTP %s), no MCP request at "
                    "all, fabricated completed A2A task: %s; denied attempts=%s; MCP checks=%s" % (
                        sorted(set(got)), short(r), r.report.authorization.denied_attempts,
                        {k: v for k, v in checks(r).items() if k.startswith("mcp")}))
        attempt("C16", c16)

        def c17():
            # scope sentence: does the report say that the worker URL is configuration, not tied to the delegation?
            with LiarWorker() as liar:
                r, _ = run(liar, task, started)
                text = " ".join(r.report.limits).lower()
                words = [w for w in ("coordinator", "delegat", "configur", "url") if w in text.replace(
                    "as the verifier is configured to expect them", "")]
                return not words, ("limits of a conformant report mention that the observed worker is the verifier's "
                                   "configuration and is not tied to the delegation: %s (words found: %s)" % (bool(words), words))
        attempt("C17", c17)
    finish()


if __name__ == "__main__":
    main()
