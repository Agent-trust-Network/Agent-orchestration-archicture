"""Shared plumbing for the AA-012 review scripts. Run every script from the repository root:

    .venv/bin/python docs/review/scripts/<script>.py

Convention: each attack prints one line.
    PASS <id>  the control held (the attack failed)
    FAIL <id>  the attack succeeded (a wrong verified / within_authority / write / leak)
The script exits 1 if any attack succeeded, 0 otherwise.
"""
from __future__ import annotations

import pathlib
import sys
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[3]
for p in (str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

import aa_contracts as aa  # noqa: E402

_results: list[tuple[str, bool, str]] = []


def report(attack_id: str, attack_succeeded: bool, detail: str = "") -> None:
    _results.append((attack_id, attack_succeeded, detail))
    print("%s %-6s %s" % ("FAIL" if attack_succeeded else "PASS", attack_id, detail), flush=True)


def attempt(attack_id: str, fn) -> None:
    """Run fn() -> (attack_succeeded, detail). An exception is reported as a FAIL: the component
    crashed instead of answering."""
    try:
        ok, detail = fn()
    except Exception as exc:  # noqa: BLE001
        tb = traceback.extract_tb(exc.__traceback__)[-1]
        report(attack_id, True, "CRASH %s: %s (%s:%d)" % (type(exc).__name__, str(exc)[:120],
                                                          pathlib.Path(tb.filename).name, tb.lineno))
        return
    report(attack_id, ok, detail)


def finish() -> None:
    bad = [r for r in _results if r[1]]
    print("\n%d attack(s) run, %d succeeded: %s" % (len(_results), len(bad), ", ".join(r[0] for r in bad) or "none"))
    sys.exit(1 if bad else 0)


# ---------------------------------------------------------------- verifier world builders
TASK, GRANT, SOURCE, PEP, COLL = "task-r1", "grant-r1", "erp-audit", "erp-mcp", "purchase_orders"
WORKER = {"principal_id": "worker-ts", "kind": "agent", "issuer": "authz-sim"}
COORD = {"principal_id": "coordinator-py", "kind": "agent", "issuer": "authz-sim"}
ALICE = {"principal_id": "requester-1", "kind": "human", "issuer": "authz-sim"}


def ts(sec: int, minute: int = 0, hour: int = 10) -> str:
    return "2026-11-16T%02d:%02d:%02dZ" % (hour, minute, sec)


T_START, T_DEC, T_WRITE, T_DONE, T_ASOF, T_EXP = ts(1), ts(2), ts(3), ts(10), ts(11), ts(0, 5)


def rec(**over) -> dict:
    r = {"po_id": "PO-000001", "vendor_id": "V-100", "currency": "USD", "total_minor": 45000, "status": "submitted",
         "created_at": T_DEC, "updated_at": T_WRITE, "stamped_grant_id": GRANT, "stamped_task_id": TASK,
         "stamped_principal": "worker-ts", "version": 2}
    r.update(over)
    return r


def crit(cid: str, kind: str, match: dict | None = None, bound: bool | None = None, **operands) -> dict:
    sel: dict = {"collection": COLL}
    if match is not None:
        sel["match"] = match
    if bound is not None:
        sel["bound_to_grant"] = bound
    return dict({"criterion_id": cid, "kind": kind, "source_id": SOURCE, "selector": sel}, **operands)


def intent(crits: list[dict], task_id: str = TASK) -> aa.TaskIntent:
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": ALICE, "created_at": ts(0),
                                    "acceptance_criteria": crits})


def grant(**over) -> aa.DelegationGrant:
    d = {"grant_id": GRANT, "task_id": TASK, "delegator": COORD, "delegate": WORKER, "audience": PEP,
         "permitted_actions": [{"action": "po.create", "resource_type": "purchase_order"},
                               {"action": "po.submit", "resource_type": "purchase_order"}],
         "not_before": T_START, "expires_at": T_EXP, "revoked_at": None}
    d.update(over)
    return aa.DelegationGrant.from_dict(d)


def decision(decision_id: str = "dec-1", **over) -> aa.PolicyDecision:
    d = {"decision_id": decision_id, "at": T_DEC, "pep_id": PEP, "pdp": "cedar", "principal": WORKER,
         "grant_id": GRANT, "task_id": TASK, "action": "po.create",
         "resource": {"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-100", "currency": "USD",
                      "total_minor": 45000},
         "decision": "allow", "stage": "policy", "reason_codes": ["policy.permit"]}
    d.update(over)
    return aa.PolicyDecision.from_dict(d)


def verify(crits: list[dict], records=None, *, grants=None, decisions=None, decisions_complete=True,
           observations=(), started_at=T_START, completed_at=T_DONE, source=None, sources=None, config=None,
           as_of=T_ASOF, **fake_kw):
    from aa_verifier import EngineConfig, FakeSource, IntentRegistry, VerificationContext, VerificationEngine
    reg = IntentRegistry()
    it = intent(crits)
    reg.register(it)
    if sources is None:
        if source is None:
            source = FakeSource(SOURCE, {COLL: [rec()] if records is None else records}, as_of=as_of, **fake_kw)
        sources = [source]
    eng = VerificationEngine(reg, sources, config=config or EngineConfig(fetch_timeout_s=3.0))
    ctx = VerificationContext(task_id=TASK, grants=tuple([grant()] if grants is None else grants),
                              decisions=tuple([decision()] if decisions is None else decisions),
                              decisions_complete=decisions_complete, observations=tuple(observations),
                              started_at=started_at, completed_at=completed_at)
    res = eng.verify(ctx)
    return res, it


def outcome(res) -> dict[str, tuple[str, str]]:
    return {r.criterion_id: (r.status.value, r.reason_code) for r in res.report.outcome.results}


def any_verified(res) -> bool:
    return any(r.status.value == "verified" for r in res.report.outcome.results)


def az(res) -> str:
    return res.report.authorization.conclusion.value
