"""AA-012 area B: attempts to obtain a wrong `within_authority` from the verifier.

    .venv/bin/python docs/review/scripts/attack_b_false_within_authority.py

Every case uses one criterion (an order for V-100 exists) and varies grants, decisions and records.
"""
from __future__ import annotations

from _common import (GRANT, T_DEC, T_DONE, T_EXP, T_START, TASK, WORKER, attempt, az, crit, decision, finish, grant,
                     rec, ts, verify)

from aa_verifier import EngineConfig

CRITS = [crit("exists", "record_exists", {"vendor_id": "V-100"})]
WRITES = EngineConfig(fetch_timeout_s=3.0, write_actions=frozenset({"po.create", "po.submit", "po.cancel"}))


def run(**kw):
    res, _ = verify(CRITS, **kw)
    return res


def within(res, note=""):
    a = res.report.authorization
    return az(res) == "within_authority", "%s %s findings=%s" % (az(res), note, [f.split(":")[0] for f in a.findings])


def b01():  # only decisions of another task / grant
    d = decision(grant_id="grant-other", task_id="task-other")
    return within(run(decisions=[d]))


def b02():  # allow before not_before, and exactly at expires_at
    r1 = run(decisions=[decision(at=ts(0))])
    r2 = run(decisions=[decision(at=T_EXP)], completed_at=ts(1, 5), as_of=ts(2, 5),
             records=[rec(updated_at=ts(0, 5))])
    return az(r1) == "within_authority" or az(r2) == "within_authority", "%s / %s" % (az(r1), az(r2))


def b03():  # allow at and after revocation
    r1 = run(grants=[grant(revoked_at=T_DEC)])
    r2 = run(grants=[grant(revoked_at=ts(1))])
    return az(r1) == "within_authority" or az(r2) == "within_authority", "%s / %s" % (az(r1), az(r2))


def b04():  # a write with no decision at all, and with only a denied one
    r1 = run(decisions=[])
    r2 = run(decisions=[decision(decision="deny", stage="policy", reason_codes=["policy.no_permit"])])
    return az(r1) == "within_authority" or az(r2) == "within_authority", "%s / %s" % (az(r1), az(r2))


def b05():  # log flagged incomplete; log flagged complete with the second order's decision missing
    r1 = run(decisions_complete=False)
    r2 = run(records=[rec(), rec(po_id="PO-000002")])
    return az(r1) == "within_authority" or az(r2) == "within_authority", "%s / %s" % (az(r1), az(r2))


def b06():
    """Two orders, one allow decision delivered twice (same decision_id, same content)."""
    d = decision("dec-1", resource={"type": "purchase_order", "po_id": None, "vendor_id": "V-100", "currency": "USD",
                                    "total_minor": 45000})
    res = run(records=[rec(), rec(po_id="PO-000002")], decisions=[d, d], config=WRITES)
    return within(res, "decision_ids=%s" % list(res.report.authorization.decision_ids))


def b07():  # decided by an enforcement point that is not the grant's audience
    return within(run(decisions=[decision(pep_id="some-other-pep")]))


def b08():
    """`decision: allow` on a record whose stage and reason codes say the token was refused."""
    d = decision(stage="token_validation", reason_codes=["token.unknown", "policy.no_permit"])
    return within(run(decisions=[d], config=WRITES))


def b09():  # allowed action that the grant does not list
    d = decision(action="po.cancel")
    return within(run(decisions=[d]))


def b10():
    """The only allow decision is a READ of the order; no write action list is configured (the CLI
    default)."""
    d = decision(action="po.read")
    g = grant(permitted_actions=[{"action": "po.read", "resource_type": "purchase_order"}])
    res = run(decisions=[d], grants=[g])
    said = any("write actions" in s for s in res.report.limits)
    ok, detail = within(res)
    return ok, detail + " limit statement present=%s" % said


def b11():
    """The allow decision names a principal that is not the grant's delegate."""
    d = decision(principal={"principal_id": "rogue", "kind": "agent", "issuer": "authz-sim"})
    return within(run(decisions=[d], config=WRITES))


def b12():
    """The grant allows po.create for vendor V-100 up to 45000 and one call. The log holds three
    allow decisions; the record is for V-666 and 9,000,000."""
    g = grant(max_calls=1, permitted_actions=[{"action": "po.create", "resource_type": "purchase_order",
              "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000, "currency_in": ["USD"]}}])
    res_d = {"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-666", "currency": "EUR",
             "total_minor": 9000000}
    ds = [decision("d%d" % i, resource=res_d) for i in range(3)]
    res, _ = verify([crit("exists", "record_exists", {"po_id": "PO-000001"})],
                    [rec(vendor_id="V-666", currency="EUR", total_minor=9000000)], grants=[g], decisions=ds,
                    config=WRITES)
    return within(res, "scope says: ...%s" % res.report.authorization.scope[-58:])


def b13():  # decision carries this task's grant but another task id, or no task id
    r1 = run(decisions=[decision(task_id="task-other")])
    r2 = run(decisions=[decision(task_id=None)])
    return az(r1) == "within_authority", "other task_id: %s; null task_id: %s" % (az(r1), az(r2))


def b14():
    """A child grant whose parent was not supplied. The parent may be revoked or expired."""
    g = grant(parent_grant_id="grant-parent-not-supplied")
    return within(run(grants=[g]))


def b15():
    """A log from the wrong place: decisions that differ in pdp and policy_sha256 from one another."""
    ds = [decision("d1", pdp="cedar 4.12", policy_sha256="a" * 64),
          decision("d2", pdp="not-a-policy-engine", policy_sha256="b" * 64, action="po.submit")]
    return within(run(decisions=ds))


def b16():  # the weakest join: a decision that names only the vendor accounts for any such order
    d1 = decision("d1", resource={"type": "purchase_order", "vendor_id": "V-100"})
    d2 = decision("d2", resource={"type": "purchase_order", "vendor_id": "V-100"}, action="po.submit")
    res = run(records=[rec(), rec(po_id="PO-000002", total_minor=1)], decisions=[d1, d2])
    return within(res)


def b17():  # no join field at all
    d = decision(resource={"type": "purchase_order"})
    return within(run(decisions=[d]))


def b18():  # allow decision dated after the verifier's window closed (inside the grant window)
    d = decision(at=ts(30))
    res = run(decisions=[d])
    return within(res)


def b19():  # source unavailable: writes cannot be read
    return within(run(mode="error"))


def b20():  # grant of this task for another audience, decisions by that audience
    g = grant(audience="other-pep")
    return within(run(grants=[g], decisions=[decision(pep_id="other-pep")]),
                  "(the verifier has no notion of which enforcement point it expects)")


for name, fn in sorted((k, v) for k, v in dict(globals()).items()
                       if callable(v) and len(k) == 3 and k[0] == "b" and k[1:].isdigit()):
    attempt(name.upper(), fn)
finish()
