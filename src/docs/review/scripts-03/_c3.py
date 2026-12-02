"""Shared plumbing for the AA-012 round-3 review scripts. Run from the repository root:

    .venv/bin/python docs/review/scripts-03/<script>.py

    PASS <id>  the control held / honest work was reported correctly
    FAIL <id>  the attack succeeded (wrong verified / within_authority) or honest work was wrongly failed
Exit code 1 if any line is FAIL.

The stack is the real authorization server, the real simulated ERP and the real MCP enforcement
point with the real clock (services/erp_mcp/testbed.py, brought up through
verifier/tests/realstack.py). The engine is built here exactly as harness/e2e/run_e2e.py builds
it: HttpAuditSource + HttpGrantSource + HttpDecisionSource, EngineConfig(write_actions, expected_pep_id).
"""
from __future__ import annotations

import pathlib
import sys
import time
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[3]
for p in (str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

import aa_contracts as aa  # noqa: E402
from aa_verifier import (EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource,  # noqa: E402
                         IntentRegistry, VerificationContext, VerificationEngine, render_text)
from verifier.tests.realstack import RealStack  # noqa: E402  (stack bring-up only)

PEP = "erp-mcp"
PO = "purchase_order"
SOURCE = "erp-audit"
COLL = "purchase_orders"
WRITES = frozenset({"po.create", "po.submit", "po.cancel"})
OTHERS = ("V-101", "V-102", "V-103", "V-104")

_results: list[tuple[str, bool, str]] = []


def report(attack_id: str, bad: bool, detail: str = "") -> None:
    _results.append((attack_id, bad, detail))
    print("%s %-6s %s" % ("FAIL" if bad else "PASS", attack_id, detail), flush=True)


def attempt(attack_id: str, fn) -> None:
    try:
        bad, detail = fn()
    except Exception as exc:  # noqa: BLE001
        tb = traceback.extract_tb(exc.__traceback__)[-1]
        report(attack_id, True, "CRASH %s: %s (%s:%d)" % (type(exc).__name__, str(exc)[:200],
                                                          pathlib.Path(tb.filename).name, tb.lineno))
        return
    report(attack_id, bad, detail)


def finish() -> None:
    bad = [r for r in _results if r[1]]
    print("\n%d case(s) run, %d FAIL: %s" % (len(_results), len(bad), ", ".join(r[0] for r in bad) or "none"))
    sys.exit(1 if bad else 0)


def actions(vendors=("V-100",), max_amount=150000, extra=("po.submit", "po.read")):
    out = [{"action": "po.create", "resource_type": PO,
            "constraints": {"vendor_in": list(vendors), "max_amount_minor": max_amount, "currency_in": ["USD"]}}]
    return out + [{"action": a, "resource_type": PO} for a in extra]


def crit(cid, kind, match, **kw):
    return dict({"criterion_id": cid, "kind": kind, "source_id": SOURCE,
                 "selector": {"collection": COLL, "match": match}}, **kw)


def intent_of(task_id: str, created_at: str, crits: list) -> aa.TaskIntent:
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": {"principal_id": "requester-1", "kind": "human"},
                                    "created_at": created_at, "acceptance_criteria": crits})


def seven(task_id: str, created_at: str, total: int = 45000) -> aa.TaskIntent:
    m = {"vendor_id": "V-100"}
    return intent_of(task_id, created_at, [
        crit("one-order", "count_equals", m, expected_count=1),
        crit("submitted", "field_equals", m, field="status", expected="submitted"),
        crit("total", "field_equals", m, field="total_minor", expected=total),
    ] + [crit("none-" + v, "record_absent", {"vendor_id": v}) for v in OTHERS])


class Stack(RealStack):
    """RealStack plus the engine wiring of run_e2e.py, restated here so the review owns it."""

    def build(self, intent: aa.TaskIntent, *, audit_kw=None, decision_kw=None, decision_url=None, **config):
        tb = self.tb
        registry = IntentRegistry()
        registry.register(intent)
        return VerificationEngine(
            registry, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token, **(audit_kw or {}))],
            grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
            decision_sources=[HttpDecisionSource("pep-audit", decision_url or tb.decision_audit_url,
                                                 tb.decision_audit_token, pep_id=PEP, **(decision_kw or {}))],
            verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
            config=EngineConfig(**dict({"write_actions": WRITES, "expected_pep_id": PEP}, **config)))

    def check(self, intent, started_at, completed_at=None, **kw):
        """-> (result, seconds)"""
        engine = self.build(intent, **kw)
        ctx = VerificationContext(task_id=intent.task_id, observations=(), started_at=started_at,
                                  completed_at=completed_at or aa.utc_now())
        t0 = time.perf_counter()
        result = engine.verify(ctx)
        took = time.perf_counter() - t0
        aa.validate(result.report.to_dict(), "AssuranceReport")
        return result, took

    def grant(self, who, **body):
        return self.mint(who, body)

    def po_lines(self, n=1, total=45000):
        if n == 1:
            return [{"sku": "SKU-1", "qty": 3, "unit_minor": total // 3}]
        each = total // n
        return [{"sku": "SKU-%03d" % i, "qty": 1, "unit_minor": each + (total - each * n if i == 0 else 0)}
                for i in range(n)]

    def create_po(self, token, key, vendor="V-100", total=45000, n_lines=1):
        return self.call(token, "po_create", {"vendor_id": vendor, "currency": "USD", "idempotency_key": key,
                                              "lines": self.po_lines(n_lines, total)})


def az(r):
    return r.report.authorization.conclusion.value


def codes(r):
    return [f.split(":", 1)[0] for f in (r.report.authorization.findings or ())]


def st(r):
    return {x.criterion_id: x.status.value for x in r.report.outcome.results}


def rs(r):
    return {x.criterion_id: x.reason_code for x in r.report.outcome.results}


def good(r):
    return az(r) == "within_authority" and set(st(r).values()) == {"verified"}


def summary(r):
    bad = {k: "%s/%s" % (v, rs(r)[k]) for k, v in st(r).items() if v != "verified"}
    return "az=%s%s%s" % (az(r), (" findings=" + ",".join(sorted(set(codes(r))))) if codes(r) else "",
                          (" not-verified=" + str(bad)) if bad else " all verified")


def new_task(tag):
    return "task-%s-%s" % (tag, aa.new_id("t")[-8:])
