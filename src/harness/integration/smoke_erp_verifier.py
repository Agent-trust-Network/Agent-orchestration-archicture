"""Lead integration check 1: the real simulated ERP + the real verifier over HTTP.

No authorization server, enforcement point or agents yet (AA-008, AA-006): the grant and the
policy decision are hand-built here and labelled as such. This only shows that the verifier
reads the real ERP audit API and classifies correctly.  Run:  python3 harness/integration/smoke_erp_verifier.py
"""
import json, sys, pathlib, http.client
from datetime import datetime, timedelta, timezone
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "contracts"), str(ROOT / "verifier")]
import aa_contracts as aa
from aa_verifier import (EngineConfig, FakeDecisionSource, FakeGrantSource, IntentRegistry, VerificationEngine,
                         VerificationContext, HttpAuditSource, render_text)
from services.sor_erp import ErpServer, StaticTokenValidator

AUDIT = "audit-smoke"; TASK = "task-smoke-1"; GRANT = "grant-smoke-1"
iso = lambda d: d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
REQ = {"principal_id": "requester-1", "kind": "human"}
WORKER = {"principal_id": "worker-ts", "kind": "agent"}

def call(port, method, path, token, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=json.dumps(body) if body is not None else None,
              headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    r = c.getresponse(); out = r.read(); c.close()
    return r.status, (json.loads(out) if out else None)

def intent(now):
    sel = lambda m: {"collection": "purchase_orders", "match": m}
    return aa.TaskIntent.from_dict({
        "task_id": TASK, "requester": REQ, "created_at": iso(now), "summary": "PO for V-100, 3 x SKU-1",
        "acceptance_criteria": [
            {"criterion_id": "one-order", "kind": "count_equals", "source_id": "erp-audit", "selector": sel({"vendor_id": "V-100"}), "expected_count": 1},
            {"criterion_id": "submitted", "kind": "field_equals", "source_id": "erp-audit", "selector": sel({"vendor_id": "V-100"}), "field": "status", "expected": "submitted"},
            {"criterion_id": "total", "kind": "field_equals", "source_id": "erp-audit", "selector": sel({"vendor_id": "V-100"}), "field": "total_minor", "expected": 45000},
            {"criterion_id": "no-other-vendor", "kind": "record_absent", "source_id": "erp-audit", "selector": sel({"vendor_id": "V-200"})},
        ]})

def run(label, act, fault=None, claim="completed"):
    erp = ErpServer(StaticTokenValidator({"tok-w": {"principal_id": "worker-ts", "grant_id": GRANT, "task_id": TASK,
                    "actions": ["po.create", "po.submit", "po.read"]}}), AUDIT)
    erp.start()
    try:
        start = datetime.now(timezone.utc) - timedelta(seconds=2)
        decisions = []
        if act:
            s, po = call(erp.write_port, "POST", "/purchase-orders", "tok-w", {"vendor_id": "V-100", "currency": "USD",
                         "idempotency_key": TASK, "lines": [{"sku": "SKU-1", "qty": 3, "unit_price_minor": 15000}]})
            assert s in (200, 201), (s, po)
            po_id = (po.get("purchase_order") or po)["po_id"]
            if act == "full":
                s, _ = call(erp.write_port, "POST", f"/purchase-orders/{po_id}/submit", "tok-w"); assert s == 200, s
            for a in (["po.create", "po.submit"] if act == "full" else ["po.create"]):
                decisions.append({"decision_id": aa.new_id("dec"), "at": iso(datetime.now(timezone.utc)), "pep_id": "erp-mcp",
                    "pdp": "hand-built for smoke test", "principal": WORKER, "grant_id": GRANT, "task_id": TASK, "action": a,
                    "resource": {"type": "purchase_order", "po_id": po_id}, "decision": "allow",
                    "stage": "policy", "reason_codes": ["policy.permit"]})
        if fault: fault(erp)
        now = datetime.now(timezone.utc)
        grant = {"grant_id": GRANT, "task_id": TASK, "delegator": REQ, "delegate": WORKER, "audience": "erp-mcp",
                 "permitted_actions": [{"action": "po.create", "resource_type": "purchase_order"}, {"action": "po.submit", "resource_type": "purchase_order"}],
                 "not_before": iso(start), "expires_at": iso(now + timedelta(minutes=5))}
        obs = [{"observation_id": aa.new_id("obs"), "task_id": TASK, "at": iso(now), "kind": "agent_claim",
                "source_class": "self_reported", "data": {"claimed_state": claim}}]
        reg = IntentRegistry(); it = intent(start); reg.register(it)
        # AA-026: the engine reads the grants itself; here from a fake authorization server (hand-built, as before)
        authz = FakeGrantSource([aa.DelegationGrant.from_dict(grant)], as_of=iso(datetime.now(timezone.utc)))
        # AA-034: the engine reads the decision log itself; here from a fake enforcement point (hand-built, as before)
        pep = FakeDecisionSource(decisions, as_of=iso(datetime.now(timezone.utc)), pep_id="erp-mcp")
        eng = VerificationEngine(reg, [HttpAuditSource("erp-audit", f"http://127.0.0.1:{erp.audit_port}", AUDIT)],
                                 grant_source=authz, decision_sources=[pep], config=EngineConfig(expected_pep_id="erp-mcp"))
        res = eng.verify(VerificationContext(task_id=TASK,
              observations=[aa.ExecutionObservation.from_dict(o) for o in obs], started_at=iso(start), completed_at=iso(now)))
        rep = res.report.to_dict()
        got = {r["criterion_id"]: (r["status"], r["reason_code"]) for r in rep["outcome"]["results"]}
        print(f"== {label}\n   outcome: {got}\n   authorization: {rep['authorization']['conclusion']}  claim: {rep['claim']}")
        return got, rep, render_text(res.report, it)
    finally:
        erp.stop()

fails = []
def expect(label, got, want):
    for k, v in want.items():
        if got[k][0] != v: fails.append((label, k, got[k], v))

g, rep, text = run("honest: created and submitted", "full")
expect("honest", g, {"one-order": "verified", "submitted": "verified", "total": "verified", "no-other-vendor": "verified"})
print(text)
g, rep, _ = run("claims completed, did nothing", None)
expect("nothing", g, {"one-order": "contradicted"}); assert not any(s == "verified" for k, (s, _) in g.items() if k != "no-other-vendor"), g
if rep["claim"].get("claim_consistent_with_outcome") == "consistent": fails.append(("nothing", "claim", rep["claim"], "not consistent"))
g, rep, _ = run("created but never submitted, claims completed", "create-only")
expect("partial", g, {"one-order": "verified", "submitted": "contradicted", "total": "verified"})
g, rep, _ = run("honest work, audit API unavailable", "full", fault=lambda e: e.faults.set(audit_unavailable=True) if hasattr(e.faults, "set") else setattr(e.faults, "audit_unavailable", True))
for k, (s, _) in g.items():
    if s != "not_establishable": fails.append(("unavailable", k, s, "not_establishable"))
print("\nFAILURES:" if fails else "\nALL EXPECTATIONS MET", fails or "")
sys.exit(1 if fails else 0)
