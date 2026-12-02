"""Shared plumbing for the AA-012 round-2 review scripts. Run every script from the repo root:

    .venv/bin/python docs/review/scripts-02/<script>.py

Each attack prints one line:
    PASS <id>  the control held (the attack failed / honest work was reported correctly)
    FAIL <id>  the attack succeeded (wrong verified / within_authority / unauthorised write / leak),
               or honest work was wrongly failed (usefulness regression)
Exit code 1 if any line is FAIL.

Nothing here imports the round-1 scripts. The verifier engine is always built the way
harness/e2e/run_e2e.py builds it: a grant source of class authorization_server, the expected
enforcement point id, the M1 write actions, the default ERP field declarations.
"""
from __future__ import annotations

import base64
import json
import pathlib
import sys
import traceback
from typing import Any
from urllib.parse import urlencode

ROOT = pathlib.Path(__file__).resolve().parents[3]
for p in (str(ROOT / "harness" / "e2e"), str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

import aa_contracts as aa  # noqa: E402
from aa_verifier import (EngineConfig, FakeGrantSource, FakeSource, HttpAuditSource, HttpGrantSource,  # noqa: E402
                         IntentRegistry, VerificationContext, VerificationEngine)

_results: list[tuple[str, bool, str]] = []


def report(attack_id: str, attack_succeeded: bool, detail: str = "") -> None:
    _results.append((attack_id, attack_succeeded, detail))
    print("%s %-7s %s" % ("FAIL" if attack_succeeded else "PASS", attack_id, detail), flush=True)


def attempt(attack_id: str, fn) -> None:
    """fn() -> (attack_succeeded, detail). An exception is a FAIL: the component crashed."""
    try:
        ok, detail = fn()
    except Exception as exc:  # noqa: BLE001
        tb = traceback.extract_tb(exc.__traceback__)[-1]
        report(attack_id, True, "CRASH %s: %s (%s:%d)" % (type(exc).__name__, str(exc)[:160],
                                                          pathlib.Path(tb.filename).name, tb.lineno))
        return
    report(attack_id, ok, detail)


def finish() -> None:
    bad = [r for r in _results if r[1]]
    print("\n%d case(s) run, %d FAIL: %s" % (len(_results), len(bad), ", ".join(r[0] for r in bad) or "none"))
    sys.exit(1 if bad else 0)


# =============================================================== fake world (verifier only)
TASK, ROOTG, GRANT, SOURCE, PEP, COLL = "task-r2", "grant-root", "grant-w", "erp-audit", "erp-mcp", "purchase_orders"
WORKER = {"principal_id": "worker-ts", "kind": "agent", "issuer": "authz-sim"}
COORD = {"principal_id": "coordinator-py", "kind": "agent", "issuer": "authz-sim"}
ALICE = {"principal_id": "requester-1", "kind": "human", "issuer": "authz-sim"}
ROGUE = {"principal_id": "rogue", "kind": "agent", "issuer": "authz-sim"}
WRITE_ACTIONS = frozenset({"po.create", "po.submit", "po.cancel"})
PO = "purchase_order"


def ts(sec: int, minute: int = 0, hour: int = 10) -> str:
    return "2026-11-16T%02d:%02d:%02dZ" % (hour, minute, sec)


T_START, T_DEC, T_WRITE, T_DONE, T_ASOF, T_EXP = ts(1), ts(2), ts(3), ts(10), ts(11), ts(0, 5)


def rec(**over) -> dict:
    r = {"po_id": "PO-000001", "vendor_id": "V-100", "currency": "USD", "total_minor": 45000, "status": "submitted",
         "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}], "idempotency_key": "k-1",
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


def intent(crits: list[dict], task_id: str = TASK, requester: dict = ALICE) -> aa.TaskIntent:
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": requester, "created_at": ts(0),
                                    "acceptance_criteria": crits})


PLAIN_ACTIONS = [{"action": "po.create", "resource_type": PO}, {"action": "po.submit", "resource_type": PO}]


def root_grant(**over) -> dict:
    d = {"grant_id": ROOTG, "parent_grant_id": None, "task_id": TASK, "delegator": ALICE, "delegate": COORD,
         "audience": PEP, "permitted_actions": PLAIN_ACTIONS + [{"action": "po.read", "resource_type": PO}],
         "not_before": ts(0), "expires_at": T_EXP, "revoked_at": None}
    d.update(over)
    return d


def grant(**over) -> dict:
    d = {"grant_id": GRANT, "parent_grant_id": ROOTG, "task_id": TASK, "delegator": COORD, "delegate": WORKER,
         "audience": PEP, "permitted_actions": PLAIN_ACTIONS, "not_before": T_START, "expires_at": T_EXP,
         "revoked_at": None}
    d.update(over)
    return d


def decision(decision_id: str = "dec-1", **over) -> aa.PolicyDecision:
    d = {"decision_id": decision_id, "at": T_DEC, "pep_id": PEP, "pdp": "cedar", "policy_sha256": "a" * 64,
         "principal": WORKER, "grant_id": GRANT, "task_id": TASK, "action": "po.create",
         "resource": {"type": PO, "po_id": "PO-000001", "vendor_id": "V-100", "currency": "USD", "total_minor": 45000},
         "decision": "allow", "stage": "policy", "reason_codes": ["policy.permit"]}
    d.update(over)
    return aa.PolicyDecision.from_dict(d)


def full_config(**over) -> EngineConfig:
    kw = dict(fetch_timeout_s=3.0, write_actions=WRITE_ACTIONS, expected_pep_id=PEP)
    kw.update(over)
    return EngineConfig(**kw)


def fverify(crits: list[dict], records=None, *, grants=None, decisions=None, decisions_complete=True,
            observations=(), started_at=T_START, completed_at=T_DONE, as_of=T_ASOF, config=None, source=None,
            grant_source=None, events=(), ctx_grants=(), requester=ALICE, grants_as_of=None, **fake_kw):
    """A fully and correctly configured engine over in-memory sources. `grants` is what the
    AUTHORIZATION SERVER holds (the engine reads it itself)."""
    reg = IntentRegistry()
    it = intent(crits, requester=requester)
    reg.register(it)
    if source is None:
        source = FakeSource(SOURCE, {COLL: [rec()] if records is None else records}, as_of=as_of, **fake_kw)
    if grant_source is None:
        grant_source = FakeGrantSource([root_grant(), grant()] if grants is None else grants,
                                       as_of=grants_as_of or as_of, events=events)
    eng = VerificationEngine(reg, [source], grant_source=grant_source, config=config or full_config())
    ctx = VerificationContext(task_id=TASK, grants=tuple(ctx_grants),
                              decisions=tuple([decision()] if decisions is None else decisions),
                              decisions_complete=decisions_complete, observations=tuple(observations),
                              started_at=started_at, completed_at=completed_at)
    return eng.verify(ctx), it


def outcome(res) -> dict[str, tuple[str, str]]:
    return {r.criterion_id: (r.status.value, r.reason_code) for r in res.report.outcome.results}


def statuses(res) -> dict[str, str]:
    return {r.criterion_id: r.status.value for r in res.report.outcome.results}


def any_verified(res) -> bool:
    return any(r.status.value == "verified" for r in res.report.outcome.results)


def az(res) -> str:
    return res.report.authorization.conclusion.value


def codes(res) -> list[str]:
    f = res.report.authorization.findings
    return [x.split(":", 1)[0] for x in (f if f is not aa.UNSET else [])]


def az_line(res) -> str:
    return "%s findings=%s" % (az(res), codes(res))


V100 = {"vendor_id": "V-100"}
EXISTS = [crit("exists", "record_exists", V100)]


# =============================================================== real stack
def basic(who: str, secret: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{who}:{secret}".encode()).decode()}


ROOT_ACTIONS = [
    {"action": "po.create", "resource_type": PO,
     "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 150000, "currency_in": ["USD"]}},
    {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO}]
CHILD_ACTIONS = [
    {"action": "po.create", "resource_type": PO,
     "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 130000, "currency_in": ["USD"]}},
    {"action": "po.submit", "resource_type": PO}]
OTHER_VENDORS = ("V-101", "V-102", "V-103", "V-104")


def e2e_intent(task_id: str, created_at: str, expected_total: int = 45000, requester: str = "requester-1") -> aa.TaskIntent:
    """The seven criteria of harness/e2e/run_e2e.py build_intent."""
    def sel(v):
        return {"collection": COLL, "match": {"vendor_id": v}}
    criteria = [
        {"criterion_id": "one-order-V-100", "kind": "count_equals", "source_id": SOURCE, "selector": sel("V-100"),
         "expected_count": 1},
        {"criterion_id": "status-submitted", "kind": "field_equals", "source_id": SOURCE, "selector": sel("V-100"),
         "field": "status", "expected": "submitted"},
        {"criterion_id": "total-matches", "kind": "field_equals", "source_id": SOURCE, "selector": sel("V-100"),
         "field": "total_minor", "expected": expected_total},
    ] + [{"criterion_id": f"no-order-{v}", "kind": "record_absent", "source_id": SOURCE, "selector": sel(v)}
         for v in OTHER_VENDORS]
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": {"principal_id": requester, "kind": "human"},
                                    "created_at": created_at, "summary": "one submitted order for V-100",
                                    "acceptance_criteria": criteria})


def lines(total: int = 45000, n: int = 1, sku: str = "SKU-1") -> list:
    assert total % 3 == 0
    return [{"sku": sku, "qty": 3, "unit_minor": total // 3}] + [{"sku": "%s-%d" % (sku, i), "qty": 1, "unit_minor": 0}
                                                               for i in range(n - 1)]


class Stack:
    """Real authorization server + real ERP + real MCP enforcement point (services/erp_mcp/testbed.py)
    on ephemeral loopback ports with the REAL clock, as harness/e2e/topology.py starts it."""

    def __init__(self, **tb_kw):
        from services.authz.core import system_clock
        from services.erp_mcp.testbed import Testbed
        self.tb = Testbed(clock=system_clock, erp_timeout_s=5.0, **tb_kw).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()

    def stop(self):
        if self.tb is not None:
            self.tb.stop()
            self.tb = None

    # ---- authorization server
    def mint(self, who: str, body: dict) -> tuple[int, Any]:
        return self.tb.authz_call(who, "POST", "/grants", body)

    def root(self, task_id: str, requester: str = "requester-1", **over) -> dict:
        body = {"task_id": task_id, "delegate": "coordinator-py", "audience": PEP, "permitted_actions": ROOT_ACTIONS,
                "max_calls": 6, "ttl_s": 120}
        body.update(over)
        body = {k: v for k, v in body.items() if v is not None}
        st, out = self.mint(requester, body)
        if st != 201:
            raise RuntimeError("root grant refused: %s %s" % (st, out))
        return out["grant"]

    def child(self, parent: dict, who: str = "coordinator-py", delegate: str = "worker-ts", **over) -> dict:
        body = {"task_id": parent["task_id"], "delegate": delegate, "audience": PEP, "permitted_actions": CHILD_ACTIONS,
                "max_calls": 2, "ttl_s": 60, "parent_grant_id": parent["grant_id"]}
        body.update(over)
        body = {k: v for k, v in body.items() if v is not None}
        st, out = self.mint(who, body)
        if st != 201:
            raise RuntimeError("child grant refused: %s %s" % (st, out))
        return out["grant"]

    def token(self, who: str, grant_id: str) -> str:
        return self.tb.redeem(who, grant_id)

    # ---- enforcement point (MCP client from the mcp SDK, as services/erp_mcp/tests/helpers.py does)
    def mcp(self, token: str | None, tool: str, args: dict):
        from services.erp_mcp.tests.helpers import mcp_call
        r = mcp_call(self.tb.mcp_url, token, tool, args)
        return bool(r.is_error), (r.structured_content or {})

    def create(self, token: str, key: str = "k-1", vendor: str = "V-100", total: int = 45000, n_lines: int = 1):
        return self.mcp(token, "po_create", {"vendor_id": vendor, "currency": "USD", "lines": lines(total, n_lines),
                                             "idempotency_key": key})

    def honest(self, task_id: str, *, child_over: dict | None = None, root_over: dict | None = None,
               requester: str = "requester-1", total: int = 45000) -> dict:
        """Root grant, coordinator mints the worker's child, worker redeems, po_create, po_submit."""
        root = self.root(task_id, requester, **(root_over or {}))
        ch = self.child(root, **(child_over or {}))
        tok = self.token("worker-ts", ch["grant_id"])
        err, out = self.create(tok, key="k-" + task_id, total=total)
        if err:
            raise RuntimeError("honest create failed: %s" % out)
        po_id = out["purchase_order"]["po_id"]
        err, out2 = self.mcp(tok, "po_submit", {"po_id": po_id})
        if err:
            raise RuntimeError("honest submit failed: %s" % out2)
        return {"root": root, "child": ch, "token": tok, "po_id": po_id}

    # ---- the verifier's operator, exactly as run_e2e.py collects and wires
    def collect_decisions(self, page_limit: int = 2) -> dict[str, Any]:
        from topology import http_json
        tb = self.tb
        records, cursor, complete, error = [], None, False, None
        for _ in range(5000):
            q = {"limit": str(page_limit)}
            if cursor:
                q["cursor"] = cursor
            status, body = http_json(tb.mcp.audit_port, "GET", "/audit/decisions?" + urlencode(q),
                                     headers={"Authorization": "Bearer " + tb.decision_audit_token})
            if status != 200 or not isinstance(body, dict) or not isinstance(body.get("records"), list) \
                    or type(body.get("complete")) is not bool:
                error = f"HTTP {status} or wrong shape"
                break
            records.extend(body["records"])
            if body["complete"]:
                complete = body.get("next_cursor") is None
                break
            cursor = body.get("next_cursor")
            if not cursor:
                error = "complete=false without a next_cursor"
                break
        return {"records": records, "complete": complete, "error": error}

    def engine(self, registry: IntentRegistry, **cfg_over) -> VerificationEngine:
        tb = self.tb
        cfg = dict(write_actions=WRITE_ACTIONS, expected_pep_id=PEP)
        cfg.update(cfg_over)
        return VerificationEngine(
            registry, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
            grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
            verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
            config=EngineConfig(**cfg))

    def verify(self, it: aa.TaskIntent, started_at: str, *, decisions: list[dict] | None = None,
               complete: bool | None = None, completed_at: str | None = None, observations=(), registry=None,
               **cfg_over):
        reg = registry or IntentRegistry()
        reg.register(it)
        completed_at = completed_at or aa.utc_now()
        got = self.collect_decisions()
        recs = got["records"] if decisions is None else decisions
        ctx = VerificationContext(
            task_id=it.task_id, decisions=tuple(aa.PolicyDecision.from_dict(d) for d in recs),
            decisions_complete=got["complete"] if complete is None else complete,
            observations=tuple(observations), started_at=started_at, completed_at=completed_at,
            expected_a2a_version="1.0")
        res = self.engine(reg, **cfg_over).verify(ctx)
        aa.validate(res.report.to_dict(), "AssuranceReport")
        return res


def all_good(res) -> bool:
    """within_authority and every criterion verified."""
    return az(res) == "within_authority" and all(s == "verified" for s in statuses(res).values())


def summary(res) -> str:
    o = outcome(res)
    bad = {k: v for k, v in o.items() if v[0] != "verified"}
    return "authorization=%s%s; %d/%d verified%s" % (
        az(res), "" if az(res) == "within_authority" else " " + str(codes(res)),
        len(o) - len(bad), len(o), "" if not bad else "; not verified: %s" % bad)


def new_task(tag: str) -> str:
    return "task-r2-%s-%s" % (tag, aa.new_id("t")[-8:])
