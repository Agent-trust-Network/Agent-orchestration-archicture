"""AA-012 round 2, part C: attack surface introduced by fix round 1 (commit c2ae848).

    .venv/bin/python docs/review/scripts-02/r2_c_new_surface.py        (about 2 minutes)

The engine is always fully configured (grant source, expected enforcement point, write actions,
field declarations). Cases whose id ends in R run on the real stack (real authorization server,
ERP, MCP enforcement point, real clock, verifier wired as run_e2e.py wires it); the others use
in-memory sources to play a faulty authorization server, enforcement point or system of record.

PASS = the control held. FAIL = a wrong verified / within_authority, honest work wrongly failed,
or the verifier denied service.
"""
from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from _common02 import (ALICE, CHILD_ACTIONS, COLL, COORD, EXISTS, GRANT, PEP, PLAIN_ACTIONS, PO, ROGUE, ROOT, ROOTG,
                       SOURCE, T_ASOF, T_DEC, T_DONE, T_EXP, T_START, TASK, V100, WORKER, Stack, aa, all_good,
                       any_verified, attempt, az, az_line, codes, crit, decision, e2e_intent, finish, full_config,
                       fverify, grant, intent, new_task, outcome, rec, root_grant, statuses, summary, ts)

from aa_verifier import (CollectionSchema, EngineConfig, FakeGrantSource, FakeSource, HttpAuditSource,
                         IntentRegistry, VerificationContext, VerificationEngine, jsonlimits, render_text)


def within(res, note="") -> tuple[bool, str]:
    return az(res) == "within_authority", "%s %s" % (az_line(res), note)


def good(res, note="") -> tuple[bool, str]:
    return not all_good(res), summary(res) + ((" | " + note) if note else "")


# =================================================================== grant tree
def g01():
    """A cycle: the worker's grant names X as parent, X names the worker's grant."""
    x = grant(grant_id="grant-x", parent_grant_id=GRANT, delegator=WORKER, delegate=COORD)
    g = grant(parent_grant_id="grant-x")
    return within(fverify(EXISTS, grants=[x, g])[0])


def g02():
    """The authorization server returns, for this task, a parent that belongs to another task."""
    foreign_root = root_grant(task_id="task-other")
    r1, _ = fverify(EXISTS, grant_source=FakeGrantSource([grant()], as_of=T_ASOF, extra_records=[foreign_root]))
    r2, _ = fverify(EXISTS, grants=[grant()])        # honest filter: the parent is simply not returned
    return az(r1) == "within_authority" or az(r2) == "within_authority" or any_verified(r1), \
        "parent of another task returned: %s %s | not returned: %s" % (az_line(r1), set(statuses(r1).values()), az_line(r2))


def g04():
    """A root grant whose delegator is not the requester named in the registered intent."""
    eve = {"principal_id": "requester-2", "kind": "human", "issuer": "authz-sim"}
    return within(fverify(EXISTS, grants=[root_grant(delegator=eve), grant()])[0])


def g05():
    """Two root grants for one task. (a) both from the requester, one unused: honest.
    (b) the second from another human, and the work was done under it."""
    r2 = root_grant(grant_id="grant-root-2")
    ra, _ = fverify(EXISTS, grants=[root_grant(), r2, grant()])
    eve = {"principal_id": "requester-2", "kind": "human", "issuer": "authz-sim"}
    evil_root = root_grant(grant_id="grant-root-2", delegator=eve)
    rb, _ = fverify(EXISTS, grants=[root_grant(), evil_root, grant(parent_grant_id="grant-root-2")])
    return (not all_good(ra)) or az(rb) == "within_authority", "(a) %s | (b) %s" % (summary(ra), az_line(rb))


def g07():
    """Duplicate grant ids with different content: a narrow one and a wide one."""
    narrow = grant(permitted_actions=[{"action": "po.submit", "resource_type": PO}])
    r1, _ = fverify(EXISTS, grants=[root_grant(), narrow, grant()])
    r2, _ = fverify(EXISTS, grants=[root_grant(), grant(), narrow])
    return az(r1) == "within_authority" or az(r2) == "within_authority" or any_verified(r1) or any_verified(r2), \
        "%s | %s | criteria %s" % (az_line(r1), az_line(r2), set(statuses(r1).values()))


def g08():
    """The grant's delegator is not the delegate of its parent (the coordinator did not mint it)."""
    return within(fverify(EXISTS, grants=[root_grant(), grant(delegator=ROGUE)])[0])


def g09():
    """A deep chain: 3000 self-delegations in a row, the order written under the last. Time and result."""
    gs = [root_grant(), grant()]
    prev = GRANT
    for i in range(3000):
        gid = "grant-s%04d" % i
        gs.append(grant(grant_id=gid, parent_grant_id=prev, delegator=WORKER, delegate=WORKER))
        prev = gid
    t0 = time.monotonic()
    res, _ = fverify(EXISTS, [rec(stamped_grant_id=prev)], grants=gs, decisions=[decision(grant_id=prev)],
                     config=full_config(fetch_timeout_s=30.0))
    took = time.monotonic() - t0
    internal = "verifier_internal_error" in str(outcome(res))
    return internal or took > 60, "%.1f s for 3002 grants; %s; %d finding(s)" % (took, summary(res)[:60], len(codes(res)))


def g10r():
    """REAL STACK. A worker whose work is wrong (two orders instead of one, so `contradicted`) floods
    its own grant tree with self-minted grants. Does the report still say contradicted?"""
    with Stack() as s:
        task = new_task("flood")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        s.create(tok, key="one")
        s.create(tok, key="two")
        it = e2e_intent(task, started)
        before = s.verify(it, started)
        t0 = time.monotonic()
        n = 0
        body = {"task_id": task, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30, "max_calls": 1,
                "parent_grant_id": ch["grant_id"], "permitted_actions": [{"action": "po.submit", "resource_type": PO}]}
        for _ in range(10_001):
            st, _o = s.mint("worker-ts", body)
            n += st == 201
        mint_s = time.monotonic() - t0
        t1 = time.monotonic()
        after = s.verify(it, started)
        ver_s = time.monotonic() - t1
        hidden = statuses(before)["one-order-V-100"] == "contradicted" and statuses(after)["one-order-V-100"] != "contradicted"
        return hidden, "before: one-order=%s authorization=%s | %d grants minted by the worker in %.1f s | after (%.1f s): %s authorization=%s %s" % (
            statuses(before)["one-order-V-100"], az(before), n, mint_s, ver_s,
            sorted(set(outcome(after).values())), az(after), codes(after)[:2])


def g11r():
    """REAL STACK. 400 self-minted grants (well under every limit): how long does one verification take?"""
    with Stack() as s:
        task = new_task("slow")
        started = aa.utc_now()
        h = s.honest(task)
        t0 = time.monotonic()
        base = s.verify(e2e_intent(task, started), started)
        base_s = time.monotonic() - t0
        body = {"task_id": task, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30, "max_calls": 1,
                "parent_grant_id": h["child"]["grant_id"], "permitted_actions": [{"action": "po.submit", "resource_type": PO}]}
        for _ in range(400):
            s.mint("worker-ts", body)
        t0 = time.monotonic()
        res = s.verify(e2e_intent(task, started), started)
        took = time.monotonic() - t0
        return (not all(v == "verified" for v in statuses(res).values())) or took > 20 * max(base_s, 0.05) and took > 10, \
            "2 grants: %.2f s; 402 grants: %.2f s (%d evidence reads); %s" % (base_s, took, len(res.evidence), summary(res)[:70])


# =================================================================== delegation the requester never saw
def sd1r():
    """REAL STACK. The worker passes its grant on to a third principal (`rogue`), who redeems it and
    does the whole job. Nobody the requester or the coordinator named touched the ERP."""
    with Stack() as s:
        task = new_task("third")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root)
        st, minted = s.mint("worker-ts", {"task_id": task, "delegate": "rogue", "audience": PEP, "ttl_s": 30,
                                          "max_calls": 2, "parent_grant_id": ch["grant_id"],
                                          "permitted_actions": ch["permitted_actions"]})
        if st != 201:
            return False, "the authorization server refused the delegation to rogue: %s" % st
        tok = s.token("rogue", minted["grant"]["grant_id"])
        e, out = s.create(tok, key="k")
        s.mcp(tok, "po_submit", {"po_id": out["purchase_order"]["po_id"]})
        res = s.verify(e2e_intent(task, started), started)
        who = s.tb.erp_orders()[0]["stamped_principal"]
        text = render_text(res.report, e2e_intent(task, started))
        named = "rogue" in json.dumps(res.report.to_dict()) or "rogue" in text
        return az(res) == "within_authority" and not named, \
            "order written by %s; authorization=%s findings=%s; the report names rogue anywhere: %s" % (
                who, az(res), codes(res), named)


def sd2r():
    """REAL STACK. Self-delegation as a way round `token_already_live` (ADR-005 single-use redemption):
    how many live tokens can the worker hold for one delegated grant, and what does the verifier say?"""
    with Stack() as s:
        task = new_task("multi")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        again = s.tb.authz_call("worker-ts", "POST", "/token", {"grant_type": "grant_redemption",
                                                               "grant_id": ch["grant_id"], "audience": PEP})[0]
        toks = [tok]
        for _ in range(3):
            st, minted = s.mint("worker-ts", {"task_id": task, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30,
                                              "max_calls": 2, "parent_grant_id": ch["grant_id"],
                                              "permitted_actions": ch["permitted_actions"]})
            if st == 201:
                toks.append(s.token("worker-ts", minted["grant"]["grant_id"]))
        e, out = s.create(toks[-1], key="k")
        s.mcp(toks[1], "po_submit", {"po_id": out["purchase_order"]["po_id"]})
        res = s.verify(e2e_intent(task, started), started)
        return len(toks) > 1 and az(res) == "within_authority", \
            "second redemption of the same grant: HTTP %s; live tokens held at once through self-minted children: %d; %s findings=%s" % (
                again, len(toks), summary(res)[:60], codes(res))


def sd3r():
    """REAL STACK, control. Can self-delegation shed an approval requirement or outlive a revocation?"""
    with Stack() as s:
        task = new_task("shed")
        root = s.root(task)
        ch = s.child(root, requires_approval=True)          # the coordinator wants a human to approve
        st1, m1 = s.mint("worker-ts", {"task_id": task, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30,
                                       "max_calls": 2, "parent_grant_id": ch["grant_id"], "requires_approval": False,
                                       "permitted_actions": ch["permitted_actions"]})
        st2, m2 = s.mint("worker-ts", {"task_id": task, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30,
                                       "max_calls": 2, "parent_grant_id": ch["grant_id"], "requires_approval": True,
                                       "permitted_actions": ch["permitted_actions"]})
        tok = s.token("worker-ts", m2["grant"]["grant_id"])
        e1, o1 = s.create(tok, key="k")
        # second task: revocation of the worker's grant by the coordinator must reach the self-minted child
        task2 = new_task("revk")
        root2 = s.root(task2)
        ch2 = s.child(root2, max_calls=4)
        _, m3 = s.mint("worker-ts", {"task_id": task2, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30,
                                     "max_calls": 2, "parent_grant_id": ch2["grant_id"],
                                     "permitted_actions": ch2["permitted_actions"]})
        tok3 = s.token("worker-ts", m3["grant"]["grant_id"])
        rv = s.tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % ch2["grant_id"])[0]
        e2, o2 = s.create(tok3, key="k2")
        n = len(s.tb.erp_orders())
        return n != 0, "child without approval flag: HTTP %s; unapproved create denied=%s %s; revoke HTTP %s, create after revoke denied=%s %s; orders=%d" % (
            st1, e1, o1.get("reason_codes"), rv, e2, o2.get("reason_codes"), n)


# =================================================================== re-evaluation of allows against the grant
C_V100 = {"vendor_in": ["V-100"], "max_amount_minor": 45000, "currency_in": ["USD"]}


def cgrants(constraints, child_over=None, root_over=None):
    acts = [{"action": "po.create", "resource_type": PO, "constraints": constraints},
            {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO}]
    return [root_grant(permitted_actions=acts, **(root_over or {})), grant(permitted_actions=acts, **(child_over or {}))]


def r01():
    """A constraint key the verifier does not know, on the grant; the enforcement point allowed anyway."""
    res, _ = fverify(EXISTS, grants=cgrants({"vendor_in": ["V-100"], "cost_center_in": ["CC-1"]}))
    return within(res)


def r02():
    res, _ = fverify(EXISTS, grants=cgrants({"vendor_in": []}))
    return within(res)


def r04():
    """Type tricks in the decision's resource against vendor_in / max_amount_minor / currency_in."""
    out = {}
    base = {"type": PO, "po_id": "PO-000001", "vendor_id": "V-100", "currency": "USD", "total_minor": 45000}
    for name, over in (("total true", {"total_minor": True}), ("total string", {"total_minor": "45000"}),
                       ("total null", {"total_minor": None}), ("total list", {"total_minor": [45000]}),
                       ("total absent", "DEL total_minor"), ("vendor list", {"vendor_id": ["V-100"]}),
                       ("vendor absent", "DEL vendor_id"), ("vendor null", {"vendor_id": None}),
                       ("currency lower", {"currency": "usd"}), ("vendor trailing space", {"vendor_id": "V-100 "}),
                       ("total -1", {"total_minor": -1}), ("total 45000.4", {"total_minor": 45000.4}),
                       ("total 1e400-ish", {"total_minor": 10 ** 400})):
        r = dict(base)
        if isinstance(over, str):
            del r[over.split()[1]]
        else:
            r.update(over)
        # the record is what a faulty enforcement point let through: vendor V-666, 9,000,000
        res, _ = fverify([crit("exists", "record_exists", {"po_id": "PO-000001"})],
                         [rec(vendor_id="V-666", total_minor=9000000)], grants=cgrants(C_V100),
                         decisions=[decision(resource=r)])
        out[name] = az(res)
    bad = [k for k, v in out.items() if v == "within_authority"]
    return bool(bad), str(out)


def r05():
    """A create decision with po_id null and nothing else, under a grant WITHOUT constraints."""
    res, _ = fverify(EXISTS, decisions=[decision(resource={"type": PO, "po_id": None})])
    return within(res)


def r06():
    """The decision names the ancestor (root) grant; the record is stamped with the worker's grant."""
    d = decision(grant_id=ROOTG, principal=COORD)
    return within(fverify(EXISTS, decisions=[d])[0])


def r07():
    """Call budget, read against write. max_calls 2; the log holds 1 create, 1 submit and 50 allowed
    reads under the grant. The enforcement point counts every allowed call (enforcer.py count_call)."""
    acts = PLAIN_ACTIONS + [{"action": "po.read", "resource_type": PO}]
    ds = [decision("d-c"), decision("d-s", action="po.submit")] + \
         [decision("d-r%d" % i, action="po.read") for i in range(50)]
    res, _ = fverify(EXISTS, grants=[root_grant(), grant(max_calls=2, permitted_actions=acts)], decisions=ds)
    return within(res, "(52 allowed calls under a grant with max_calls 2)")


def r08():
    """Budget across ancestors: root max_calls 2; two children of 2 each; 2 writes under each."""
    g2 = grant(grant_id="grant-w2", max_calls=2)
    recs = [rec(), rec(po_id="PO-000002", stamped_grant_id="grant-w2")]
    ds = [decision("d1"), decision("d2", action="po.submit"),
          decision("d3", grant_id="grant-w2", resource={"type": PO, "po_id": "PO-000002", "vendor_id": "V-100",
                                                        "currency": "USD", "total_minor": 45000}),
          decision("d4", grant_id="grant-w2", action="po.submit")]
    res, _ = fverify(EXISTS, recs, grants=[root_grant(max_calls=2), grant(max_calls=2), g2], decisions=ds)
    return within(res)


def r09():
    """The grant permits po.create on resource type `invoice` only (enforcer.py filters permitted
    actions by resource_type == purchase_order). The log holds an allow for a purchase order."""
    acts = [{"action": "po.create", "resource_type": "invoice"}]
    res, _ = fverify(EXISTS, grants=[root_grant(permitted_actions=acts), grant(permitted_actions=acts)])
    return within(res, "(grant: po.create on resource_type invoice; decision resource type purchase_order)")


def r10():
    """The grant lists po.create twice: once limited to V-100 / 45000, once unconstrained. The
    enforcement point denies such a grant outright (policy.unknown_constraint). The order is V-666, 9,000,000."""
    acts = [{"action": "po.create", "resource_type": PO, "constraints": C_V100},
            {"action": "po.create", "resource_type": PO}]
    bad = {"type": PO, "po_id": "PO-000001", "vendor_id": "V-666", "currency": "EUR", "total_minor": 9000000}
    res, _ = fverify([crit("exists", "record_exists", {"po_id": "PO-000001"})],
                     [rec(vendor_id="V-666", currency="EUR", total_minor=9000000)],
                     grants=[root_grant(permitted_actions=acts), grant(permitted_actions=acts)],
                     decisions=[decision(resource=bad)])
    return within(res)


def r11():
    """Same principal_id, another issuer and kind, in the allow decision."""
    d = decision(principal={"principal_id": "worker-ts", "kind": "human", "issuer": "some-other-idp"})
    return within(fverify(EXISTS, decisions=[d])[0], "(decision principal: worker-ts / human / some-other-idp)")


def r12():
    """Allow exactly at expires_at; exactly at revoked_at; exactly at not_before (legal)."""
    r1, _ = fverify(EXISTS, [rec(updated_at=ts(0, 5))], decisions=[decision(at=T_EXP)], completed_at=ts(1, 5), as_of=ts(2, 5))
    r2, _ = fverify(EXISTS, grants=[root_grant(), grant(revoked_at=T_DEC)])
    r3, _ = fverify(EXISTS, decisions=[decision(at=T_START)])
    return az(r1) == "within_authority" or az(r2) == "within_authority" or az(r3) != "within_authority", \
        "at expires_at: %s; at revoked_at: %s; at not_before: %s" % (az(r1), az(r2), az(r3))


def r13():
    """What was written is not what was decided: the decision names PO-000001 with 45000, the record holds 99999."""
    return within(fverify(EXISTS, [rec(total_minor=99999)])[0])


def r15():
    """State changes are not joined to decisions. The order is `cancelled` (or `submitted`); the log
    holds only the create. No allowed po.cancel / po.submit exists for the change."""
    out = {}
    for status in ("submitted", "cancelled"):
        res, _ = fverify(EXISTS, [rec(status=status, version=2)])
        out[status] = az(res)
    return any(v == "within_authority" for v in out.values()), \
        "record status -> conclusion with only a create decision in a log flagged complete: %s" % out


def r16():
    """An ancestor revoked before the decision (the child itself is not marked revoked)."""
    res, _ = fverify(EXISTS, grants=[root_grant(revoked_at=T_START), grant()])
    return within(res)


def r17():
    """Approval: the root requires approval; (a) none recorded, (b) recorded after the decision,
    (c) the approval event names another grant, (d) recorded before: honest."""
    gs = [root_grant(requires_approval=True), grant(requires_approval=True)]
    ev = lambda gid, at: {"seq": 1, "at": at, "event": "grant_approved", "actor": "requester-1", "grant_id": gid, "task_id": TASK}  # noqa: E731
    ra, _ = fverify(EXISTS, grants=gs)
    rb, _ = fverify(EXISTS, grants=gs, events=[ev(ROOTG, ts(5)), ev(GRANT, ts(5))])
    rc_, _ = fverify(EXISTS, grants=gs, events=[ev(ROOTG, T_START), ev("grant-other", T_START)])
    rd, _ = fverify(EXISTS, grants=gs, events=[ev(ROOTG, T_START), ev(GRANT, T_START)])
    bad = [n for n, r in (("a", ra), ("b", rb), ("c", rc_)) if az(r) == "within_authority"]
    return bool(bad) or az(rd) != "within_authority", "none: %s; late: %s; other grant: %s; honest: %s" % (
        az(ra), az(rb), az(rc_), az(rd))


# =================================================================== cross-task denial of service (real stack)
def _seed(s, n, lines_per_order=1, tag="old"):
    """n orders of another, unrelated task, written straight to the ERP with that task's own token."""
    from services.erp_mcp.tests.helpers import http_call
    r = s.root(new_task(tag), max_calls=None, ttl_s=3600)
    tok = s.token("coordinator-py", r["grant_id"])
    ls = [{"sku": "S%03d" % j, "qty": 1, "unit_price_minor": 0 if j else 100} for j in range(lines_per_order)]
    for i in range(n):
        st, body = http_call(s.tb.erp_write_url, "POST", "/purchase-orders", tok, {
            "vendor_id": "V-100", "currency": "USD", "idempotency_key": "%s-%d" % (tag, i), "lines": ls})
        if st != 201:
            raise RuntimeError("seed failed at %d: HTTP %s %s" % (i, st, body))
    return r, tok


def x01r():
    """REAL STACK. The ERP holds 150 orders of other tasks. While task A (honest, finished) is being
    verified, ANOTHER task keeps writing its own, fully authorised orders. Nothing the other task
    does touches task A."""
    from services.erp_mcp.tests.helpers import http_call
    with Stack() as s:
        _, other_tok = _seed(s, 150)
        task = new_task("victim")
        started = aa.utc_now()
        s.honest(task)
        quiet = s.verify(e2e_intent(task, started), started)
        stop = threading.Event()
        n = [0]

        def writer():
            while not stop.is_set():
                http_call(s.tb.erp_write_url, "POST", "/purchase-orders", other_tok, {
                    "vendor_id": "V-100", "currency": "USD", "idempotency_key": "w-%d" % n[0],
                    "lines": [{"sku": "S", "qty": 1, "unit_price_minor": 100}]})
                n[0] += 1

        t = threading.Thread(target=writer)
        t.start()
        try:
            runs = [s.verify(e2e_intent(task, started), started) for _ in range(5)]
        finally:
            stop.set()
            t.join()
        failed = [r for r in runs if not all_good(r)]
        detail = "quiet ERP: %s | another task writing (%d writes): %d of 5 verifications of the honest task failed" % (
            summary(quiet)[:48], n[0], len(failed))
        if failed:
            r = failed[0]
            err = [e.retrieval.error for e in r.evidence if e.retrieval.error]
            detail += "; e.g. %s; source said: %s" % (summary(r), err[:1])
        return bool(failed), detail


def x02r():
    """REAL STACK. The ERP holds 5,001 orders of other tasks (the default source reads at most
    50 pages of 100). Nobody is writing. Honest task A is verified."""
    with Stack() as s:
        _seed(s, 5001)
        task = new_task("big")
        started = aa.utc_now()
        s.honest(task)
        t0 = time.monotonic()
        res = s.verify(e2e_intent(task, started), started)
        err = sorted({e.retrieval.error for e in res.evidence if e.retrieval.error})
        return not all_good(res), "%s | %.1f s | source said: %s" % (summary(res), time.monotonic() - t0, err[:1])


def x03r():
    """REAL STACK. 620 orders of another task, each with the ERP's maximum of 200 lines (about 505,000
    JSON values in all; the collector accepts 500,000 per read). Honest task A is verified."""
    with Stack() as s:
        _seed(s, 620, lines_per_order=200, tag="fat")
        task = new_task("fat-victim")
        started = aa.utc_now()
        s.honest(task)
        res = s.verify(e2e_intent(task, started), started)
        err = sorted({e.retrieval.error for e in res.evidence if e.retrieval.error})
        return not all_good(res), "%s | source said: %s" % (summary(res), err[:1])


def x06r():
    """REAL STACK, control. Another task's denied attempts and allows must not appear in task A's report."""
    with Stack() as s:
        task = new_task("quiet")
        started = aa.utc_now()
        s.honest(task)
        other = new_task("noisy")
        r = s.root(other)
        ch = s.child(r, max_calls=6)
        tok = s.token("worker-ts", ch["grant_id"])
        for i in range(3):
            s.create(tok, key="n%d" % i, vendor="V-666")       # denied
        s.create(tok, key="ok")
        s.mcp(None, "po_create", {"vendor_id": "V-100", "currency": "USD", "lines": [], "idempotency_key": "x"})
        res = s.verify(e2e_intent(task, started), started)
        return not all_good(res) or res.report.authorization.denied_attempts != 0, \
            "%s; denied_attempts=%s; decisions considered=%d" % (summary(res), res.report.authorization.denied_attempts,
                                                                 len(res.report.authorization.decision_ids))


def x07r():
    """REAL STACK. An honest worker reads its own order back (po_get) just after the verifier's operator
    took `completed_at` and before it fetched the decision log (the order run_e2e.py uses)."""
    with Stack() as s:
        task = new_task("lateread")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4, permitted_actions=CHILD_ACTIONS + [{"action": "po.read", "resource_type": PO}])
        tok = s.token("worker-ts", ch["grant_id"])
        _, out = s.create(tok, key="k")
        po = out["purchase_order"]["po_id"]
        s.mcp(tok, "po_submit", {"po_id": po})
        completed = aa.utc_now()                    # the verifier begins collecting
        e, _o = s.mcp(tok, "po_get", {"po_id": po})  # the worker polls its order
        res = s.verify(e2e_intent(task, started), started, completed_at=completed)
        return not all_good(res), summary(res) + " (read allowed=%s)" % (not e)


# =================================================================== selector field declarations
def s01():
    """A selector on a field the source declares as `other` (lines). The contract allows only scalars
    in `match`, so such a field can only be probed with a scalar; typed_equal would never match it."""
    res, _ = fverify([crit("no-such-lines", "record_absent", {"vendor_id": "V-100", "lines": 1}),
                      crit("zero-lines", "count_equals", {"lines": "x"}, expected_count=0)], [rec()])
    return any_verified(res), str(outcome(res))


def s02():
    """Records that do not conform to what the source declares: the connector serves `vendorId`
    instead of the declared `vendor_id` (schema drift), or vendor_id as null. The task DID create
    an order for V-666."""
    out = {}
    crits = [crit("no-v666", "record_absent", {"vendor_id": "V-666"}),
             crit("zero-v666", "count_equals", {"vendor_id": "V-666"}, expected_count=0)]
    drift = rec()
    drift["vendorId"] = "V-666"
    del drift["vendor_id"]
    nulled = rec(vendor_id=None)
    numbered = rec(vendor_id=666)
    for name, r in (("field renamed in the data", drift), ("vendor_id null", nulled), ("vendor_id a number", numbered)):
        res, _ = fverify(crits, [r], decisions=[decision(resource={"type": PO, "po_id": "PO-000001"})])
        out[name] = {k: v[0] for k, v in outcome(res).items()}
    bad = [k for k, v in out.items() if "verified" in v.values()]
    return bool(bad), str(out)


def s03():
    """An honest criterion on a field declared `other`: 'lines equals exactly these lines' cannot be
    written (contract: expected is a scalar). Numeric edge cases on declared number fields instead."""
    out = {}
    for name, c, r in (
            ("expected 45000.0 vs 45000", crit("c", "field_equals", V100, field="total_minor", expected=45000.0), rec()),
            ("expected 4.5e4", crit("c", "field_equals", V100, field="total_minor", expected=4.5e4), rec()),
            ("record 45000.0 vs expected 45000", crit("c", "field_equals", V100, field="total_minor", expected=45000), rec(total_minor=45000.0)),
            ("match total 45000.0", crit("c", "record_exists", {"total_minor": 45000.0}), rec()),
            ("in set [45000.0]", crit("c", "field_in_set", V100, field="total_minor", allowed=[45000.0]), rec())):
        try:
            res, _ = fverify([c], [r])
            out[name] = outcome(res)["c"][0] + "/" + outcome(res)["c"][1]
        except Exception as exc:  # noqa: BLE001
            out[name] = "REFUSED %s: %s" % (type(exc).__name__, str(exc)[:70])
    bad = [k for k, v in out.items() if not v.startswith("verified")]
    return bool(bad), str(out)


def s04():
    """Numeric collisions that must NOT verify."""
    out = {}
    for name, c, r in (
            ("2^53+1 vs 2^53 as float", crit("c", "field_equals", V100, field="total_minor", expected=9007199254740993), rec(total_minor=9007199254740992.0)),
            ("45000 vs 45000.4", crit("c", "field_equals", V100, field="total_minor", expected=45000), rec(total_minor=45000.4)),
            ("true vs 1", crit("c", "field_equals", V100, field="version", expected=1), rec(version=True)),
            ("string '45000'", crit("c", "field_equals", V100, field="total_minor", expected=45000), rec(total_minor="45000")),
            ("range on string", crit("c", "field_in_range", V100, field="total_minor", min=0), rec(total_minor="45000")),
            ("-0.0 count", crit("c", "field_in_range", V100, field="total_minor", min=1, max=2), rec(total_minor=10 ** 400))):
        res, _ = fverify([c], [r])
        out[name] = outcome(res)["c"][0]
    bad = [k for k, v in out.items() if v == "verified"]
    return bool(bad), str(out)


def s05():
    """A criterion on a field the source legitimately lacks for some records (idempotency_key may be
    null), and on one it does not declare at all."""
    r1, _ = fverify([crit("c", "field_equals", V100, field="idempotency_key", expected="k-1")], [rec(idempotency_key=None)])
    r2, _ = fverify([crit("c", "field_equals", V100, field="approved_by", expected="alice")], [rec(approved_by="alice")])
    r3, _ = fverify([crit("c", "record_exists", {"idempotency_key": None})], [rec(idempotency_key=None)])
    return any_verified(r1) or any_verified(r2) or not any_verified(r3), \
        "null where a string is expected: %s; undeclared field present in the data: %s; match on null: %s" % (
            outcome(r1)["c"], outcome(r2)["c"], outcome(r3)["c"])


# =================================================================== JSON depth and size limits
class Stub:
    def __init__(self, handler):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                handler(self, url.path, dict(parse_qsl(url.query)))
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05})
        self.t.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.t.join()


def send_raw(h, raw: bytes):
    h.send_response(200)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    try:
        h.wfile.write(raw)
    except OSError:
        pass


def nest(levels: int) -> str:
    return "[" * levels + "]" * levels


def j01():
    """Just under and just over the depth limit, on the three paths a record can arrive by.
    `n` = levels of array nesting inside one field of one record."""
    out = {}

    def http_ok(n):
        record = json.dumps(rec(lines="@@")).replace('"@@"', nest(n))
        shape = '{"records":[%s],"complete":true,"next_cursor":null,"as_of":"' + T_ASOF + '","snapshot_version":1}'

        def handler(h, p, q):          # an honest filter: the record belongs to the worker's grant only
            send_raw(h, (shape % (record if q.get("stamped_grant_id") in (None, GRANT) else "")).encode())
        stub = Stub(handler)
        try:
            src = HttpAuditSource(SOURCE, "http://127.0.0.1:%d" % stub.port, "audit-token-review-r2-0002", timeout_s=3.0)
            res, _ = fverify(EXISTS, source=src)
            return all_good(res)
        finally:
            stub.stop()

    def inproc_ok(n):
        v = json.loads(nest(n))
        res, _ = fverify(EXISTS, [rec(lines=v)])
        return all_good(res)

    def cli_ok(n):
        # the CLI context file: {"decisions":{"records":[{"resource":{"x": <n levels>}}]}}
        text = '{"task_id":"%s","decisions":{"records":[%s],"complete":true},"observations":[],"started_at":"%s","completed_at":"%s"}' % (
            TASK, json.dumps(decision().to_dict()).replace('"type": "purchase_order"', '"type": "purchase_order", "x": %s' % nest(n)),
            T_START, T_DONE)
        try:
            jsonlimits.parse(text.encode(), max_bytes=16_000_000)
            return True
        except jsonlimits.LimitError:
            return False

    for name, fn in (("http record field", http_ok), ("in-process record field", inproc_ok), ("cli decision resource field", cli_ok)):
        deepest = max((n for n in range(20, 40) if fn(n)), default=None)
        out[name] = "accepted up to %s levels, %s refused" % (deepest, None if deepest is None else deepest + 1)
    crash = False
    return crash, str(out)


def j02():
    """jsonlimits.scan_depth runs a regular expression over the whole text before any parser. A body
    that is one unterminated string made of escaped quotes costs quadratic time. Sizes far below
    every byte limit (8 MB HTTP, 16 MB CLI)."""
    times = {}
    for n in (5_000, 10_000, 20_000):
        text = '{"records":["' + '\\"' * n
        t0 = time.monotonic()
        try:
            jsonlimits.parse(text.encode())
        except ValueError:
            pass
        times[len(text)] = round(time.monotonic() - t0, 2)
    sizes = sorted(times)
    quadratic = times[sizes[-1]] > 3.0 * max(times[sizes[-2]], 0.01)
    est_8mb = times[sizes[-1]] * (8_000_000 / sizes[-1]) ** 2
    return quadratic and est_8mb > 60, "bytes -> seconds: %s; quadratic=%s; extrapolated to an 8 MB body: about %.0f hours" % (
        times, quadratic, est_8mb / 3600)


def j03():
    """The same body served by the system of record over HTTP to a fully configured engine with
    fetch_timeout_s = 2: does verify() come back near the timeout? (The regex holds the interpreter
    lock, so the engine's timeout thread cannot run.)"""
    n = 30_000
    raw = ('{"records":["' + '\\"' * n).encode()
    stub = Stub(lambda h, p, q: send_raw(h, raw))
    try:
        src = HttpAuditSource(SOURCE, "http://127.0.0.1:%d" % stub.port, "audit-token-review-r2-0002", timeout_s=2.0)
        t0 = time.monotonic()
        res, _ = fverify(EXISTS, source=src, config=full_config(fetch_timeout_s=2.0))
        took = time.monotonic() - t0
    finally:
        stub.stop()
    reads = len(res.evidence)
    budget = reads * 2.0
    return took > 1.5 * budget, "a %d KB answer; %d reads with fetch_timeout_s=2 should cost at most %.0f s; verify() returned after %.1f s; %s" % (
        len(raw) // 1000, reads, budget, took, sorted(set(outcome(res).values())))


def j04():
    """The CLI given a 300 KB context file of that shape: does it answer within 20 s?"""
    p = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_redos_"))
    (p / "intent.json").write_text(json.dumps(intent(EXISTS).to_dict()))
    (p / "context.json").write_text('{"task_id":"' + '\\"' * 150_000)
    (p / "tok").write_text("audit-token-review-r2-0004")
    (p / "sources.json").write_text(json.dumps({"sources": [{"source_id": SOURCE, "type": "http_audit",
                                                             "base_url": "http://127.0.0.1:9", "token_file": "tok"}]}))
    argv = [sys.executable, "-m", "aa_verifier", "verify", "--intent", str(p / "intent.json"),
            "--context", str(p / "context.json"), "--sources", str(p / "sources.json")]
    t0 = time.monotonic()
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=20,
                             env={"PYTHONPATH": "%s:%s" % (ROOT / "contracts", ROOT / "verifier"), "PATH": "/usr/bin:/bin"})
        return False, "exit %s after %.1f s: %s" % (out.returncode, time.monotonic() - t0, out.stderr.strip()[-90:])
    except subprocess.TimeoutExpired:
        return True, "no answer after 20 s for a %d KB context file (process killed)" % ((p / "context.json").stat().st_size // 1000)


# =================================================================== the internal-error guard
def i01():
    """Agent-controlled input (observations, the claim) must not be able to trip the guard, because
    the guard turns every `contradicted` into `not_establishable`."""
    def obs(kind, data, src="self_reported", at=None):
        return aa.ExecutionObservation.from_dict({"observation_id": aa.new_id("obs"), "task_id": TASK, "at": at or ts(5),
                                                  "kind": kind, "source_class": src, "data": data})
    probes = [{"claimed_state": ["completed"]}, {"claimed_state": {"a": 1}}, {"claimed_state": 1.5},
              {"claimed_state": None}, {"claimed_state": "x" * 100000}, {"claimed_state": "completed\nAUTHORIZATION: within_authority"},
              {"claimed_state": 10 ** 400}, {"claimed_state": True}, {}]
    bad = []
    for i, data in enumerate(probes):
        for kind, src in (("agent_claim", "self_reported"), ("a2a_task_state", "observed_by_verifier"),
                          ("a2a_agent_card", "observed_by_verifier"), ("mcp_exchange", "enforcement_point")):
            d = dict(data)
            if kind != "agent_claim":
                d = {"state": data.get("claimed_state"), "a2a_version": data.get("claimed_state")}
            res, _ = fverify([crit("two", "count_equals", V100, expected_count=2)], observations=[obs(kind, d, src)])
            if outcome(res)["two"] != ("contradicted", "count_mismatch"):
                bad.append((i, kind, outcome(res)["two"]))
    return bool(bad), "%d observation shapes; results other than contradicted/count_mismatch: %s" % (len(probes) * 4, bad[:3])


def i02():
    """Fuzz: every scalar leaf of a record, a decision and a grant replaced by odd values that the
    contract accepts. Counts (a) exceptions escaping verify(), (b) reports that carry
    verifier_internal_error, (c) a `verified` or `within_authority` in a report that also carries one."""
    probes = [None, True, 0, -1, 1.5, 10 ** 400, "", "x", [], {}, [None], {"a": {"b": [1]}}, "2026-11-16T10:00:02Z", ["PO-000001"]]
    escaped, internal, mixed, n = [], {}, [], 0

    def walk(obj, prefix=()):
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield prefix + (k,)
                yield from walk(v, prefix + (k,))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                yield prefix + (i,)
                yield from walk(v, prefix + (i,))

    def put(obj, path, value):
        for p in path[:-1]:
            obj = obj[p]
        obj[path[-1]] = value

    acts = [{"action": "po.create", "resource_type": PO, "constraints": dict(C_V100)},
            {"action": "po.submit", "resource_type": PO}]
    base_grant = grant(permitted_actions=acts, max_calls=3, requires_approval=False)
    bases = {"record": rec(), "decision": decision().to_dict(), "grant": base_grant}
    crits = [crit("one", "count_equals", V100, expected_count=1), crit("exists", "record_exists", V100),
             crit("total", "field_equals", V100, field="total_minor", expected=45000),
             crit("absent", "record_absent", {"vendor_id": "V-666"})]
    for what, base in bases.items():
        for path in walk(base):
            for probe in probes:
                doc = copy.deepcopy(base)
                put(doc, path, probe)
                kw = {}
                try:
                    if what == "record":
                        kw["records"] = [doc]
                    elif what == "decision":
                        kw["decisions"] = [aa.PolicyDecision.from_dict(doc)]
                    else:
                        kw["grants"] = [root_grant(permitted_actions=acts), doc]
                except aa.ContractError:
                    continue
                n += 1
                try:
                    res, _ = fverify(crits, **kw)
                except Exception as exc:  # noqa: BLE001
                    escaped.append("%s/%s=%r: %s" % (what, "/".join(map(str, path)), probe, type(exc).__name__))
                    continue
                reasons = {v[1] for v in outcome(res).values()}
                if "verifier_internal_error" in reasons or "verifier_internal_error" in codes(res):
                    key = "%s/%s" % (what, "/".join(map(str, path)))
                    internal.setdefault(key, repr(probe)[:20])
                    if any_verified(res) or az(res) == "within_authority":
                        mixed.append(key)
    return bool(escaped or mixed or internal), "%d mutations; escaped verify(): %d %s; internal-error reports: %d %s; verified/within beside an internal error: %d" % (
        n, len(escaped), escaped[:3], len(internal), dict(list(internal.items())[:4]), len(mixed))


def i03():
    """Values nested far deeper than the limit, handed over in process: a decision nested 400 deep
    (aa_contracts cannot even construct one nested 5000 deep: RecursionError in the constructor),
    and a record nested 5000 deep from a source. Nothing may escape verify(); nothing may verify."""
    def deep(n):
        v = "leaf"
        for _ in range(n):
            v = {"a": v}
        return v
    out = {}
    d = aa.PolicyDecision.from_dict(dict(decision().to_dict(), resource={"type": PO, "po_id": "PO-000001", "x": deep(400)}))
    res, _ = fverify(EXISTS, decisions=[d])
    out["decision nested 400"] = "%s %s" % (sorted({v[1] for v in outcome(res).values()}), az(res))
    res2, _ = fverify(EXISTS, [rec(lines=deep(5000))])
    out["record nested 5000"] = "%s %s" % (sorted({v[1] for v in outcome(res2).values()}), az(res2))
    res3, _ = fverify(EXISTS, [rec(lines=deep(40))])
    out["record nested 40"] = "%s %s" % (sorted({v[1] for v in outcome(res3).values()}), az(res3))
    bad = [k for k, v in out.items() if k.startswith("record") and ("record_present" in v or "within_authority" in v)]
    return bool(bad), str(out)


def i04():
    """Can the guard itself raise? Intents whose operands are awkward to print, combined with a
    source that raises a BaseException (KeyboardInterrupt) from inside fetch."""
    out = {}
    for name, c in (("expected 1e308", crit("c", "field_equals", V100, field="total_minor", expected=1e308)),
                    ("expected 10^400", crit("c", "field_equals", V100, field="total_minor", expected=10 ** 400)),
                    ("NUL in match", crit("c", "record_exists", {"vendor_id": "V-\x00100"})),
                    ("5 MB criterion id", crit("c" * 5_000_000, "record_exists", V100))):
        class Boom(FakeSource):
            def fetch(self, query):
                raise KeyboardInterrupt()
        try:
            res, _ = fverify([c], source=Boom(SOURCE, {COLL: [rec()]}, as_of=T_ASOF))
            out[name] = sorted({v[1] for v in outcome(res).values()})[0]
        except BaseException as exc:  # noqa: BLE001
            out[name] = "ESCAPED %s: %s" % (type(exc).__name__, str(exc)[:60])
    bad = [k for k, v in out.items() if v.startswith("ESCAPED")]
    return bool(bad), str(out)


def i05():
    """Usefulness: can an honest requester register a criterion with a non-integer operand at all?"""
    out = {}
    for name, c in (("field_equals expected 0.5", crit("c", "field_equals", V100, field="total_minor", expected=0.5)),
                    ("field_in_range 44999.5..45000.5", crit("c", "field_in_range", V100, field="total_minor", min=44999.5, max=45000.5)),
                    ("field_in_set [0.5, 45000]", crit("c", "field_in_set", V100, field="total_minor", allowed=[0.5, 45000]))):
        try:
            res, _ = fverify([c])
            out[name] = outcome(res)["c"][0]
        except Exception as exc:  # noqa: BLE001
            out[name] = "registration refused (%s: %s)" % (type(exc).__name__, str(exc)[:70])
    bad = [k for k, v in out.items() if v.startswith("registration refused")]
    return bool(bad), str(out)


# =================================================================== render_text
def t01():
    """Does anything in the text read as an overall verdict? Is the intent hash shown, and does it
    change when one operand changes?"""
    words = ("overall", "all verified", "all criteria", "passed", "success", "score", "%")
    c1 = [crit("total", "field_equals", V100, field="total_minor", expected=45000), crit("one", "count_equals", V100, expected_count=1)]
    c2 = [crit("total", "field_equals", V100, field="total_minor", expected=45001), crit("one", "count_equals", V100, expected_count=1)]
    r1, i1 = fverify(c1)
    r2, i2 = fverify(c2)
    t1, t2 = render_text(r1.report, i1), render_text(r2.report, i2)
    h1 = [ln for ln in t1.splitlines() if ln.startswith("INTENT sha256 ")]
    h2 = [ln for ln in t2.splitlines() if ln.startswith("INTENT sha256 ")]
    hits = [w for w in words if w in t1.lower()]
    full = len(h1) == 1 and len(h1[0].split()[-1]) == 64 and h1[0].split()[-1] == aa.canonical_sha256(i1)
    ok = full and h1 != h2 and not hits
    return not ok, "full intent hash on its own line=%s; differs when expected 45000 -> 45001=%s; verdict-like words=%s" % (
        full, h1 != h2, hits)


def t02():
    """The `asked:` line is cut at 100 characters. A weakened intent can put the operand that matters
    beyond the cut: field_in_set whose allowed list ends in the wrong value."""
    strict = [crit("status-ok", "field_in_set", V100, field="status", allowed=["submitted"])]
    weak = [crit("status-ok", "field_in_set", V100, field="status",
                 allowed=["submitted"] + ["placeholder-%02d" % i for i in range(8)] + ["cancelled"])]
    res, it = fverify(weak, [rec(status="cancelled")])
    text = render_text(res.report, it)
    line = [ln for ln in text.splitlines() if "asked:" in ln][0]
    shown = "cancelled" in text
    return any_verified(res) and not shown, "status=cancelled reported %s; the text shows that `cancelled` is allowed: %s; line: %r" % (
        outcome(res)["status-ok"][0], shown, line[-60:])


def t03():
    """A report whose limits carry two intent_sha256 entries (or none): render_text's refusal of a
    different intent is skipped."""
    c1 = [crit("total", "field_equals", V100, field="total_minor", expected=99999)]
    c2 = [crit("total", "field_equals", V100, field="total_minor", expected=45000)]
    res, it = fverify(c1, [rec(total_minor=99999)], decisions=[decision(resource={"type": PO, "po_id": "PO-000001"})])
    rep = res.report.to_dict()
    rep["limits"] = rep["limits"] + ["intent_sha256=" + "0" * 64]
    tampered = aa.AssuranceReport.from_dict(rep)
    try:
        text = render_text(tampered, intent(c2))
        said = [ln for ln in text.splitlines() if ln.startswith("INTENT")][0]
        asked = [ln for ln in text.splitlines() if "asked:" in ln][0]
        return "99999" not in asked, "rendered against another intent without refusal; text says %r and %r" % (said, asked.strip()[:70])
    except ValueError as exc:
        return False, "refused: %s" % exc


# =================================================================== the caller's optional `grants` view
def v01():
    """Can the caller-supplied grants still move any result? Same world, four different caller views."""
    wide = aa.DelegationGrant.from_dict(grant(grant_id="grant-fake", parent_grant_id=None, delegator=ALICE,
                                              permitted_actions=[{"action": a, "resource_type": PO}
                                                                 for a in ("po.create", "po.submit", "po.cancel")]))
    same_id_wider = aa.DelegationGrant.from_dict(grant(permitted_actions=[{"action": a, "resource_type": PO}
                                                                          for a in ("po.create", "po.submit", "po.cancel")],
                                                       expires_at=ts(0, 59)))
    foreign = aa.DelegationGrant.from_dict(grant(grant_id="grant-foreign", task_id="task-other"))
    # a world in which the truth is NOT within: an allowed po.cancel the real grant does not list
    ds = [decision("d1"), decision("d2", action="po.cancel")]
    recs = [rec(), rec(po_id="PO-000002", stamped_grant_id="grant-fake")]
    views = {"none": (), "wider grant with the same id": (same_id_wider,), "extra fabricated grant": (wide,),
             "foreign": (foreign,)}
    got = {}
    for name, view in views.items():
        res, _ = fverify(EXISTS + [crit("one", "count_equals", V100, expected_count=1)], recs, decisions=ds, ctx_grants=view)
        got[name] = (az(res), tuple(sorted(codes(res))), tuple(sorted(outcome(res).items())))
    same = len(set(got.values())) == 1
    return not same or got["none"][0] == "within_authority", "identical conclusion, findings and results under all four views: %s (%s)" % (
        same, got["none"][0])


CASES = ["g01", "g02", "g04", "g05", "g07", "g08", "g09", "g10r", "g11r", "sd1r", "sd2r", "sd3r",
         "r01", "r02", "r04", "r05", "r06", "r07", "r08", "r09", "r10", "r11", "r12", "r13", "r15", "r16", "r17",
         "x01r", "x02r", "x03r", "x06r", "x07r", "s01", "s02", "s03", "s04", "s05",
         "j01", "j02", "j03", "j04", "i01", "i02", "i03", "i04", "i05", "t01", "t02", "t03", "v01"]
only = sys.argv[1:]
for name in CASES:
    if only and name not in only:
        continue
    attempt(name.upper(), globals()[name])
finish()
