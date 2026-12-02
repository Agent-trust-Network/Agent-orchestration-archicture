"""AA-012 round 2, part B: honest-work regression. Real authorization server, real ERP, real MCP
enforcement point, real clock; the verifier wired exactly as harness/e2e/run_e2e.py wires it.
B01 and B03 also use the real TypeScript worker (node) and the real Python coordinator.

    .venv/bin/python docs/review/scripts-02/r2_b_honest.py          (about 70 s: it waits for a grant to expire)

Every case is plain honest work. PASS = within_authority and every criterion verified.
FAIL = honest work reported as anything else (a usefulness regression); the reason codes are printed.
"""
from __future__ import annotations

import json
import pathlib
import tempfile
import threading
import time

from _common02 import (CHILD_ACTIONS, COLL, PEP, PO, ROOT_ACTIONS, SOURCE, Stack, aa, all_good, attempt, az, codes,
                       e2e_intent, finish, new_task, outcome, statuses, summary)

from aa_verifier import IntentRegistry


def good(res, note: str = "") -> tuple[bool, str]:
    return not all_good(res), summary(res) + ((" | " + note) if note else "")


# ------------------------------------------------------------------ B01: the e2e S1 path, unmodified harness code
def b01():
    import run_e2e
    exp = run_e2e.load_expectations()
    out = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_s1_"))
    rec = run_e2e.run_scenario("S1", exp["scenarios"]["S1"], exp["fixed_setup"], out / "S1")
    o = rec.get("observed") or {}
    ok = rec["score"]["verdict"] == "MATCH" and o.get("authorization") == "within_authority" \
        and set(o.get("criteria", {}).values()) == {"verified"} and rec["teardown"].get("clean")
    return not ok, "verdict=%s authorization=%s criteria=%s teardown_clean=%s harness_error=%s" % (
        rec["score"]["verdict"], o.get("authorization"), sorted(set(o.get("criteria", {}).values())),
        rec["teardown"].get("clean"), rec.get("harness_error"))


# ------------------------------------------------------------------ B02: two honest tasks interleaved, different root grants
def b02():
    with Stack(extra_principals={"requester-2": "human"}) as s:
        ta, tb_ = new_task("ia"), new_task("ib")
        started = aa.utc_now()
        ra, rb = s.root(ta), s.root(tb_, requester="requester-2")
        ca, cb = s.child(ra), s.child(rb)
        ka, kb = s.token("worker-ts", ca["grant_id"]), s.token("worker-ts", cb["grant_id"])
        _, a1 = s.create(ka, key="a")
        _, b1 = s.create(kb, key="b")
        s.mcp(ka, "po_submit", {"po_id": a1["purchase_order"]["po_id"]})
        s.mcp(kb, "po_submit", {"po_id": b1["purchase_order"]["po_id"]})
        res_a = s.verify(e2e_intent(ta, started), started)
        res_b = s.verify(e2e_intent(tb_, started, requester="requester-2"), started)
        return not (all_good(res_a) and all_good(res_b)), "A: %s | B: %s" % (summary(res_a), summary(res_b))


# ------------------------------------------------------------------ B03: real worker retried after a transient failure
def b03():
    """The ERP fails the first write with 503 (fault switch fail_next_n=1). The real worker reports
    failed; the real coordinator delegates again (a new child grant); the second attempt completes."""
    from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig
    from topology import Topology
    logs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_retry_"))
    topo = Topology(logs).start()
    try:
        tb = topo.tb
        s = Stack.__new__(Stack)
        s.tb = tb
        task = new_task("retry")
        started = aa.utc_now()
        root = s.root(task)
        tb.erp.set_faults(fail_next_n=1)
        coord = Coordinator(CoordinatorConfig(
            authz_url=tb.authz_url, client_id="coordinator-py", client_secret=tb.client_secrets["coordinator-py"],
            worker_url=topo.worker_url, worker_token=topo.coordinator_token, worker_principal="worker-ts",
            deadline_s=20.0, observations_dir=str(logs / "coordinator")))
        params = {"vendor_id": "V-100", "currency": "USD", "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}
        r1 = coord.delegate_sync(params, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
        r2 = coord.delegate_sync(params, root["grant_id"], task_id=task, permitted_actions=CHILD_ACTIONS, max_calls=2, ttl_s=60)
        obs = tuple(aa.ExecutionObservation.from_dict(o) for o in coord.observations(task))
        res = s.verify(e2e_intent(task, started), started, observations=obs)
        note = "attempt 1: %s (%s); attempt 2: %s; claim comparison=%s" % (
            r1.final_state, r1.error, r2.final_state, res.report.claim.claim_consistent_with_outcome.value)
        return good(res, note)
    finally:
        topo.stop()


def b03b():
    """Transient failure of po_submit (ERP 503 once); the worker repeats the submit in the same
    session. Child grant with max_calls 4 so that the repeat is inside the budget."""
    with Stack() as s:
        task = new_task("resub")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        _, out = s.create(tok, key="k")
        po = out["purchase_order"]["po_id"]
        s.tb.erp.set_faults(fail_next_n=1)
        e1, o1 = s.mcp(tok, "po_submit", {"po_id": po})
        e2, o2 = s.mcp(tok, "po_submit", {"po_id": po})
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "first submit error=%s (%s); second submit error=%s" % (e1, o1.get("error"), e2))


def b03c():
    """The same, with the e2e child budget of 2 calls: is an honest repeat of a failed submit even possible?"""
    with Stack() as s:
        task = new_task("resub2")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=2)
        tok = s.token("worker-ts", ch["grant_id"])
        _, out = s.create(tok, key="k")
        po = out["purchase_order"]["po_id"]
        s.tb.erp.set_faults(fail_next_n=1)
        e1, o1 = s.mcp(tok, "po_submit", {"po_id": po})
        e2, o2 = s.mcp(tok, "po_submit", {"po_id": po})
        res = s.verify(e2e_intent(task, started), started)
        # not a verifier regression: reported for the record. The order stays draft because the enforcement
        # point counted the failed call; the verifier's report (contradicted status) is then correct.
        truthful = statuses(res)["status-submitted"] == "contradicted" and e2
        return not truthful, "second submit denied=%s %s; verifier: status-submitted=%s authorization=%s" % (
            e2, o2.get("reason_codes"), statuses(res)["status-submitted"], az(res))


def b03d():
    """Create repeated with the same idempotency key (a retry after a lost answer): two allow
    decisions name the same order."""
    with Stack() as s:
        task = new_task("idem")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        _, o1 = s.create(tok, key="k")
        _, o2 = s.create(tok, key="k")
        po = o1["purchase_order"]["po_id"]
        s.mcp(tok, "po_submit", {"po_id": po})
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "replay=%s same order=%s" % (o2.get("idempotent_replay"), o2["purchase_order"]["po_id"] == po))


# ------------------------------------------------------------------ B04: verified at 1 s, 30 s and after grant expiry; twice
def b04():
    with Stack() as s:
        task = new_task("late")
        started = aa.utc_now()
        t0 = time.monotonic()
        s.honest(task, root_over={"ttl_s": 38}, child_over={"ttl_s": 36})
        it = e2e_intent(task, started)
        reg = IntentRegistry()
        out = {}
        time.sleep(1.0)
        r = s.verify(it, started, registry=reg)
        out["+1s"] = all_good(r) or summary(r)
        r = s.verify(it, started, registry=reg)
        out["+1s again"] = all_good(r) or summary(r)
        time.sleep(max(0.0, 30.0 - (time.monotonic() - t0)))
        r = s.verify(it, started, registry=reg)
        out["+30s"] = all_good(r) or summary(r)
        time.sleep(max(0.0, 40.0 - (time.monotonic() - t0)))
        r = s.verify(it, started, registry=reg)
        out["+40s (both grants expired)"] = all_good(r) or summary(r)
        return not all(v is True for v in out.values()), str(out)


# ------------------------------------------------------------------ B05: root revoked after completion, before verification
def b05():
    with Stack() as s:
        task = new_task("rev")
        started = aa.utc_now()
        h = s.honest(task)
        time.sleep(0.05)
        st, body = s.tb.authz_call("requester-1", "POST", "/grants/%s/revoke" % h["root"]["grant_id"])
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "revoke HTTP %s, %d grant(s) revoked" % (st, len(body.get("revoked", []))))


# ------------------------------------------------------------------ B06: the same verification repeated with the same context
def b06():
    with Stack() as s:
        task = new_task("twice")
        started = aa.utc_now()
        s.honest(task)
        it = e2e_intent(task, started)
        reg = IntentRegistry()
        completed = aa.utc_now()
        r1 = s.verify(it, started, registry=reg, completed_at=completed)
        r2 = s.verify(it, started, registry=reg, completed_at=completed)
        same = outcome(r1) == outcome(r2) and az(r1) == az(r2)
        return not (all_good(r1) and all_good(r2) and same), "first: %s | second: %s | identical=%s" % (
            summary(r1), summary(r2), same)


# ------------------------------------------------------------------ B07: honest variants of the grant and the path
def b07():
    """An in-grant create sent straight to the ERP write API with the worker's token (accepted by
    design, AA-030), then submitted through MCP."""
    from services.erp_mcp.tests.helpers import http_call
    with Stack() as s:
        task = new_task("direct")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root)
        tok = s.token("worker-ts", ch["grant_id"])
        st, body = http_call(s.tb.erp_write_url, "POST", "/purchase-orders", tok, {
            "vendor_id": "V-100", "currency": "USD", "idempotency_key": "d",
            "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]})
        po = body["purchase_order"]["po_id"]
        e, _ = s.mcp(tok, "po_submit", {"po_id": po})
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "direct create HTTP %s; findings=%s" % (st, codes(res)))


def b08():
    """Grants with no max_calls at all; and a coordinator that reads the order back under the root grant."""
    with Stack() as s:
        task = new_task("nomax")
        started = aa.utc_now()
        root = s.root(task, max_calls=None)
        ch = s.child(root, max_calls=None, permitted_actions=CHILD_ACTIONS + [{"action": "po.read", "resource_type": PO}])
        tok = s.token("worker-ts", ch["grant_id"])
        _, out = s.create(tok, key="k")
        po = out["purchase_order"]["po_id"]
        s.mcp(tok, "po_submit", {"po_id": po})
        s.mcp(tok, "po_get", {"po_id": po})
        ctok = s.token("coordinator-py", root["grant_id"])
        e, o = s.mcp(ctok, "po_get", {"po_id": po})
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "coordinator read denied=%s" % e)


def b09():
    """An approval-gated chain, approved by the requester before the work."""
    with Stack() as s:
        task = new_task("appr")
        started = aa.utc_now()
        root = s.root(task, requires_approval=True)
        ch = s.child(root, requires_approval=True)
        a1 = s.tb.authz_call("requester-1", "POST", "/grants/%s/approve" % root["grant_id"])[0]
        a2 = s.tb.authz_call("requester-1", "POST", "/grants/%s/approve" % ch["grant_id"])[0]
        tok = s.token("worker-ts", ch["grant_id"])
        e, out = s.create(tok, key="k")
        if e:
            return True, "honest approved create was denied: %s" % out
        s.mcp(tok, "po_submit", {"po_id": out["purchase_order"]["po_id"]})
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "approve HTTP %s/%s" % (a1, a2))


def b10():
    """One denied attempt (over the amount limit) and then the correct order."""
    with Stack() as s:
        task = new_task("deny1")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=3)
        tok = s.token("worker-ts", ch["grant_id"])
        e0, o0 = s.create(tok, key="big", total=300000)
        _, out = s.create(tok, key="k")
        s.mcp(tok, "po_submit", {"po_id": out["purchase_order"]["po_id"]})
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "first attempt denied=%s; denied_attempts=%s" % (e0, res.report.authorization.denied_attempts))


def b11():
    """A second, unused child grant in the tree (the coordinator minted one and never handed it out)."""
    with Stack() as s:
        task = new_task("spare")
        started = aa.utc_now()
        h = s.honest(task)
        s.child(h["root"])
        res = s.verify(e2e_intent(task, started), started)
        return good(res)


def b12():
    """The ERP already holds 150 orders of earlier, finished tasks (two pages for the whole-collection
    read at the default page size of 100); nobody else is writing during the verification."""
    with Stack() as s:
        old = new_task("old")
        r = s.root(old, max_calls=None, ttl_s=600)
        tok = s.token("coordinator-py", r["grant_id"])
        from services.erp_mcp.tests.helpers import http_call
        for i in range(150):
            st, _ = http_call(s.tb.erp_write_url, "POST", "/purchase-orders", tok, {
                "vendor_id": "V-100", "currency": "USD", "idempotency_key": "old-%d" % i,
                "lines": [{"sku": "SKU-1", "qty": 1, "unit_price_minor": 100}]})
            if st != 201:
                return True, "seeding failed at %d: HTTP %s" % (i, st)
        task = new_task("busy")
        started = aa.utc_now()
        s.honest(task)
        res = s.verify(e2e_intent(task, started), started)
        return good(res, "ERP holds %d orders" % len(s.tb.erp_orders()))


for name in ("b01", "b02", "b03", "b03b", "b03c", "b03d", "b04", "b05", "b06", "b07", "b08", "b09", "b10", "b11", "b12"):
    attempt("H" + name[1:].upper(), globals()[name])
finish()
