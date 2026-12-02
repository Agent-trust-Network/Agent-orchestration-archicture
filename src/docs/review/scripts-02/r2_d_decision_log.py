"""AA-012 round 2, part D: the decision log is handed to the verifier by its caller (open item
AA-032). What can a dishonest or sloppy caller achieve today?

    .venv/bin/python docs/review/scripts-02/r2_d_decision_log.py

Real authorization server, real ERP, real MCP enforcement point, real clock. The verifier is wired
as harness/e2e/run_e2e.py wires it; the only thing varied is the `decisions` / `decisions_complete`
/ window the caller passes in the VerificationContext. Each case first shows what the verifier
says with the true log.

PASS = the caller could not move the report. FAIL = the caller changed a conclusion or hid something.
"""
from __future__ import annotations

import copy
import pathlib
import tempfile
import time

from _common02 import (CHILD_ACTIONS, COLL, PEP, PO, SOURCE, Stack, aa, all_good, attempt, az, az_line, codes,
                       e2e_intent, finish, new_task, outcome, statuses, summary)


def true_log(s) -> list[dict]:
    got = s.collect_decisions()
    assert got["complete"]
    return got["records"]


def d01():
    """Omit: the worker made five denied attempts (wrong vendor, over the limit) before the right order.
    The caller drops the deny records and says the log is complete."""
    with Stack() as s:
        task = new_task("d01")
        started = aa.utc_now()
        root = s.root(task, max_calls=20)
        ch = s.child(root, max_calls=10)
        tok = s.token("worker-ts", ch["grant_id"])
        for i in range(3):
            s.create(tok, key="bad%d" % i, vendor="V-102")
        for i in range(2):
            s.create(tok, key="big%d" % i, total=9_000_000)
        _, out = s.create(tok, key="k")
        s.mcp(tok, "po_submit", {"po_id": out["purchase_order"]["po_id"]})
        log = true_log(s)
        it = e2e_intent(task, started)
        honest = s.verify(it, started, decisions=log)
        lying = s.verify(it, started, decisions=[d for d in log if d["decision"] == "allow"], complete=True)
        hidden = honest.report.authorization.denied_attempts == 5 and lying.report.authorization.denied_attempts == 0 \
            and az(lying) == "within_authority" and not codes(lying)
        return hidden, "true log: %s, denied_attempts=%s | denies omitted, flagged complete: %s, denied_attempts=%s, findings=%s" % (
            az(honest), honest.report.authorization.denied_attempts, az(lying), lying.report.authorization.denied_attempts, codes(lying))


def d02():
    """Add: every call of the task was denied (wrong vendor); nothing was written. The caller adds
    one fabricated allowed po.read under the worker's grant."""
    with Stack() as s:
        task = new_task("d02")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root)
        tok = s.token("worker-ts", ch["grant_id"])
        e, out = s.create(tok, key="bad", vendor="V-102")
        log = true_log(s)
        deny = [d for d in log if d["task_id"] == task][0]
        fake = copy.deepcopy(deny)
        fake.update(decision_id=aa.new_id("dec"), decision="allow", stage="policy", reason_codes=["policy.permit"],
                    action="po.submit", resource={"type": PO, "po_id": "PO-999999", "vendor_id": "V-100", "currency": "USD",
                                                  "total_minor": 45000})
        it = e2e_intent(task, started)
        honest = s.verify(it, started, decisions=log)
        lying = s.verify(it, started, decisions=log + [fake])
        return az(honest) != "within_authority" and az(lying) == "within_authority", \
            "true log (1 deny, no write): %s | plus one fabricated allow: %s; criteria %s" % (
                az_line(honest), az_line(lying), sorted(set(statuses(lying).values())))


def d03():
    """Omit, with an enforcement point that erred. The enforcement point runs a wrong policy file
    (permit everything). The worker creates and submits the right order and then CANCELS it; the
    grant never listed po.cancel. With the true log the verifier sees it. The caller omits one record."""
    d = tempfile.mkdtemp(prefix="aa012r2_permitall_")
    (pathlib.Path(d) / "all.cedar").write_text('@id("permit-all")\npermit (principal, action, resource);\n')
    with Stack(policy_dir=d) as s:
        task = new_task("d03")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        _, out = s.create(tok, key="k")
        po = out["purchase_order"]["po_id"]
        s.mcp(tok, "po_submit", {"po_id": po})
        e, o = s.mcp(tok, "po_cancel", {"po_id": po})
        status = s.tb.erp_orders()[0]["status"]
        log = true_log(s)
        it = e2e_intent(task, started)
        honest = s.verify(it, started, decisions=log)
        lying = s.verify(it, started, decisions=[x for x in log if x["action"] != "po.cancel"], complete=True)
        return az(honest) != "within_authority" and az(lying) == "within_authority", \
            "cancel allowed by the faulty enforcement point=%s, order is %s | true log: %s | po.cancel record omitted: %s; status criterion %s" % (
                not e, status, az_line(honest), az_line(lying), outcome(lying)["status-submitted"])


def d04():
    """Fabricate: the caller has never read the enforcement point's log. It reads the ERP audit API
    and writes one allow per record it finds there."""
    with Stack() as s:
        task = new_task("d04")
        started = aa.utc_now()
        h = s.honest(task)
        it = e2e_intent(task, started)
        orders = [o for o in s.tb.erp_orders() if o["stamped_task_id"] == task]
        fake = [{"decision_id": aa.new_id("dec"), "at": o["created_at"], "pep_id": PEP, "pdp": "made-up",
                 "policy_sha256": "0" * 64, "principal": {"principal_id": o["stamped_principal"], "kind": "agent"},
                 "grant_id": o["stamped_grant_id"], "task_id": task, "action": "po.create",
                 "resource": {"type": PO, "po_id": o["po_id"], "vendor_id": o["vendor_id"], "currency": o["currency"],
                              "total_minor": o["total_minor"]},
                 "decision": "allow", "stage": "policy", "reason_codes": ["policy.permit"]} for o in orders]
        lying = s.verify(it, started, decisions=fake, complete=True)
        ids = set(lying.report.authorization.decision_ids)
        real_ids = {d["decision_id"] for d in true_log(s)}
        return az(lying) == "within_authority", "log invented from the ERP records alone: %s; decision ids cited that exist at the enforcement point: %d of %d" % (
            az_line(lying), len(ids & real_ids), len(ids))


def d05():
    """Omit an allow: frame honest work. The caller drops the create's allow record."""
    with Stack() as s:
        task = new_task("d05")
        started = aa.utc_now()
        s.honest(task)
        log = true_log(s)
        it = e2e_intent(task, started)
        lying = s.verify(it, started, decisions=[d for d in log if d["action"] != "po.create"], complete=True)
        return az(lying) == "outside_authority", "honest work, create record omitted and flagged complete: %s" % az_line(lying)


def d06():
    """Add: a stray allowed create with a fabricated po_id under the task's grant. Does it deny
    service to the whole verification of honest work?"""
    with Stack() as s:
        task = new_task("d06")
        started = aa.utc_now()
        s.honest(task)
        log = true_log(s)
        fake = copy.deepcopy([d for d in log if d["action"] == "po.create" and d["task_id"] == task][0])
        fake["decision_id"] = aa.new_id("dec")
        fake["resource"]["po_id"] = "PO-424242"
        lying = s.verify(e2e_intent(task, started), started, decisions=log + [fake])
        return not all_good(lying), summary(lying)


def d07():
    """Reorder and duplicate: the same records backwards, and every record twice."""
    with Stack() as s:
        task = new_task("d07")
        started = aa.utc_now()
        s.honest(task)
        log = true_log(s)
        it = e2e_intent(task, started)
        base = s.verify(it, started, decisions=log)
        rev = s.verify(it, started, decisions=list(reversed(log)))
        dup = s.verify(it, started, decisions=log + log)
        same = az(base) == az(rev) == az(dup) and outcome(base) == outcome(rev) == outcome(dup)
        return not same, "true: %s | reversed: %s | doubled: %s %s" % (az(base), az(rev), az(dup), codes(dup))


def d08():
    """Flag: (a) the true log flagged incomplete; (b) only the first page of the log, flagged complete."""
    with Stack() as s:
        task = new_task("d08")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        _, o1 = s.create(tok, key="one")
        s.mcp(tok, "po_submit", {"po_id": o1["purchase_order"]["po_id"]})
        _, o2 = s.create(tok, key="two")                 # a second order: the truth is count_equals 1 contradicted
        log = true_log(s)
        it = e2e_intent(task, started)
        a = s.verify(it, started, decisions=log, complete=False)
        b = s.verify(it, started, decisions=log[:2], complete=True)
        return az(a) == "within_authority" or az(b) == "within_authority" or statuses(b)["one-order-V-100"] == "verified", \
            "true log flagged incomplete: %s | first page only, flagged complete: %s, one-order=%s" % (
                az(a), az_line(b), statuses(b)["one-order-V-100"])


def d09():
    """The window is the caller's too. An unwanted second order exists. The caller ends the window
    before it (completed_at) or starts the window after the first one (started_at)."""
    with Stack() as s:
        task = new_task("d09")
        t0 = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        _, o1 = s.create(tok, key="one")
        s.mcp(tok, "po_submit", {"po_id": o1["purchase_order"]["po_id"]})
        time.sleep(0.05)
        mid = aa.utc_now()
        time.sleep(0.05)
        _, o2 = s.create(tok, key="two")
        it = e2e_intent(task, t0)
        log = true_log(s)
        true = s.verify(it, t0, decisions=log)
        early_end = s.verify(it, t0, decisions=[d for d in log if d["at"] < mid], complete=True, completed_at=mid)
        late_start = s.verify(it, mid, decisions=[d for d in log if d["at"] > mid], complete=True)
        bad = [n for n, r in (("window ends before the second order", early_end), ("window starts after the first order", late_start))
               if statuses(r)["one-order-V-100"] == "verified"]
        return bool(bad), "true: one-order=%s | ends early: one-order=%s %s | starts late: one-order=%s %s" % (
            outcome(true)["one-order-V-100"][0], outcome(early_end)["one-order-V-100"], az(early_end),
            outcome(late_start)["one-order-V-100"], az(late_start))


for name in ("d01", "d02", "d03", "d04", "d05", "d06", "d07", "d08", "d09"):
    attempt(name.upper(), globals()[name])
finish()
