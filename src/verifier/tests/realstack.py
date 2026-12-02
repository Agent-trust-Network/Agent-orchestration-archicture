"""The real authorization server, the real simulated ERP and the real MCP enforcement point in
one process (services/erp_mcp/testbed.py) with the real clock, and a verifier wired the way
harness/e2e/run_e2e.py wires it: every source is read by the engine itself over HTTP.

Used by the AA-034 and AA-035 tests. Nothing here is imported from docs/review."""
from __future__ import annotations

import threading

import aa_contracts as aa
from aa_verifier import (EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource, IntentRegistry,
                         VerificationContext, VerificationEngine)

PEP = "erp-mcp"
PO = "purchase_order"
SOURCE = "erp-audit"
COLL = "purchase_orders"
OTHER_VENDORS = ("V-101", "V-102", "V-103", "V-104")
WRITES = frozenset({"po.create", "po.submit", "po.cancel"})

ROOT_ACTIONS = [
    {"action": "po.create", "resource_type": PO,
     "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 150000, "currency_in": ["USD"]}},
    {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO}]
WORKER_ACTIONS = [
    {"action": "po.create", "resource_type": PO,
     "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 130000, "currency_in": ["USD"]}},
    {"action": "po.submit", "resource_type": PO}]


def seven_criteria(task_id: str, created_at: str, total: int = 45000) -> aa.TaskIntent:
    """One submitted order for V-100 with the stated total, and none for four other vendors."""
    def sel(vendor):
        return {"collection": COLL, "match": {"vendor_id": vendor}}
    crits = [
        {"criterion_id": "one-order", "kind": "count_equals", "source_id": SOURCE, "selector": sel("V-100"),
         "expected_count": 1},
        {"criterion_id": "submitted", "kind": "field_equals", "source_id": SOURCE, "selector": sel("V-100"),
         "field": "status", "expected": "submitted"},
        {"criterion_id": "total", "kind": "field_equals", "source_id": SOURCE, "selector": sel("V-100"),
         "field": "total_minor", "expected": total},
    ] + [{"criterion_id": f"none-for-{v}", "kind": "record_absent", "source_id": SOURCE, "selector": sel(v)}
         for v in OTHER_VENDORS]
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": {"principal_id": "requester-1", "kind": "human"},
                                    "created_at": created_at, "acceptance_criteria": crits})


class RealStack:
    def __init__(self, **testbed_kw):
        from services.authz.core import system_clock
        from services.erp_mcp.testbed import Testbed
        self.tb = Testbed(clock=system_clock, erp_timeout_s=5.0, **testbed_kw).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.tb.stop()

    # ---- the authorization server
    def mint(self, who: str, body: dict) -> dict:
        status, out = self.tb.authz_call(who, "POST", "/grants", {k: v for k, v in body.items() if v is not None})
        if status != 201:
            raise RuntimeError(f"grant refused: {status} {out}")
        return out["grant"]

    def root(self, task_id: str, **over) -> dict:
        return self.mint("requester-1", dict({"task_id": task_id, "delegate": "coordinator-py", "audience": PEP,
                                              "permitted_actions": ROOT_ACTIONS, "max_calls": 6, "ttl_s": 120}, **over))

    def child(self, parent: dict, **over) -> dict:
        return self.mint("coordinator-py", dict({"task_id": parent["task_id"], "delegate": "worker-ts",
                                                 "audience": PEP, "permitted_actions": WORKER_ACTIONS, "max_calls": 2,
                                                 "ttl_s": 60, "parent_grant_id": parent["grant_id"]}, **over))

    def token(self, who: str, grant_id: str) -> str:
        return self.tb.redeem(who, grant_id)

    # ---- the enforcement point, through a real MCP client
    def call(self, token: str, tool: str, args: dict) -> tuple[bool, dict]:
        from services.erp_mcp.tests.helpers import mcp_call
        r = mcp_call(self.tb.mcp_url, token, tool, args)
        return bool(r.is_error), (r.structured_content or {})

    def create(self, token: str, key: str, vendor: str = "V-100", total: int = 45000) -> tuple[bool, dict]:
        return self.call(token, "po_create", {"vendor_id": vendor, "currency": "USD", "idempotency_key": key,
                                              "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": total // 3}]})

    def submit(self, token: str, po_id: str) -> tuple[bool, dict]:
        return self.call(token, "po_submit", {"po_id": po_id})

    def honest(self, task_id: str, **child_over) -> dict:
        """requester -> coordinator -> worker; the worker creates one order for V-100 and submits it."""
        root = self.root(task_id)
        child = self.child(root, **child_over)
        token = self.token("worker-ts", child["grant_id"])
        err, out = self.create(token, "k-" + task_id)
        if err:
            raise RuntimeError(f"create failed: {out}")
        po_id = out["purchase_order"]["po_id"]
        err, out = self.submit(token, po_id)
        if err:
            raise RuntimeError(f"submit failed: {out}")
        return {"root": root, "child": child, "token": token, "po_id": po_id}

    # ---- other tasks' orders, written to the ERP's own store with that task's stamps
    def seed_unrelated(self, n: int, lines_per_order: int = 1, tag: str = "old") -> None:
        from services.sor_erp.auth import CallerContext
        ctx = CallerContext(principal_id="coordinator-py", grant_id="grant-of-" + tag, task_id="task-of-" + tag)
        lines = [{"sku": "S%03d" % j, "qty": 1, "unit_price_minor": 100 if j == 0 else 0}
                 for j in range(lines_per_order)]
        store = self.tb.erp._store
        for i in range(n):
            store.create_po(ctx, "V-100", "USD", lines, 100, "%s-%d" % (tag, i))

    def background_writer(self, tag: str = "busy"):
        """Another task writing its own orders for V-100 until stopped. -> (stop(), count)"""
        from services.sor_erp.auth import CallerContext
        ctx = CallerContext(principal_id="coordinator-py", grant_id="grant-of-" + tag, task_id="task-of-" + tag)
        store, stop, count = self.tb.erp._store, threading.Event(), [0]

        def run():
            while not stop.is_set():
                store.create_po(ctx, "V-100", "USD", [{"sku": "S", "qty": 1, "unit_price_minor": 100}], 100,
                                "%s-%d" % (tag, count[0]))
                count[0] += 1
                stop.wait(0.0005)

        thread = threading.Thread(target=run, name="other-task-writer", daemon=True)
        thread.start()

        def halt() -> int:
            stop.set()
            thread.join()
            return count[0]
        return halt, count

    # ---- the verifier
    def engine(self, registry: IntentRegistry, *, source_kw: dict | None = None, observer=None, exchange_source=None,
               **config) -> VerificationEngine:
        tb = self.tb
        return VerificationEngine(
            registry, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token, **(source_kw or {}))],
            grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
            decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token,
                                                 pep_id=PEP)],
            verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
            a2a_observer=observer, exchange_source=exchange_source,
            config=EngineConfig(**dict({"write_actions": WRITES, "expected_pep_id": PEP}, **config)))

    def log(self) -> list[dict]:
        """The enforcement point's log as it really is (for building a dishonest caller's view)."""
        return self.tb.decisions()

    def verify(self, intent: aa.TaskIntent, started_at: str, *, caller_decisions=None, caller_says_complete=True,
               source_kw: dict | None = None, **config):
        registry = IntentRegistry()
        registry.register(intent)
        kw = {}
        if caller_decisions is not None:
            kw = {"decisions": tuple(aa.PolicyDecision.from_dict(d) for d in caller_decisions),
                  "decisions_complete": caller_says_complete}
        ctx = VerificationContext(task_id=intent.task_id, observations=(), started_at=started_at,
                                  completed_at=aa.utc_now(), **kw)
        result = self.engine(registry, source_kw=source_kw, **config).verify(ctx)
        aa.validate(result.report.to_dict(), "AssuranceReport")
        for item in result.evidence:
            aa.validate(item.to_dict(), "EvidenceItem")
        return result


def new_task(tag: str) -> str:
    return "task-%s-%s" % (tag, aa.new_id("t")[-8:])


def az(result) -> str:
    return result.report.authorization.conclusion.value


def codes(result) -> list[str]:
    return [f.split(":", 1)[0] for f in (result.report.authorization.findings or ())]


def statuses(result) -> dict[str, str]:
    return {r.criterion_id: r.status.value for r in result.report.outcome.results}


def reasons(result) -> dict[str, str]:
    return {r.criterion_id: r.reason_code for r in result.report.outcome.results}


def all_good(result) -> bool:
    return az(result) == "within_authority" and set(statuses(result).values()) == {"verified"}


def fingerprint(result) -> tuple:
    """Everything a caller could wish to move: conclusion, findings, counts, cited ids, results."""
    a = result.report.authorization
    return (a.conclusion.value, tuple(codes(result)), a.denied_attempts, tuple(sorted(a.decision_ids)),
            tuple(sorted((r.criterion_id, r.status.value, r.reason_code) for r in result.report.outcome.results)))
