"""Shared plumbing for the AA-012 round-4 review scripts. Run from the repository root:

    .venv/bin/python docs/review/scripts-04/<script>.py

    PASS <id>  the control held / honest work was reported correctly
    FAIL <id>  the attack succeeded (a wrong or misleading conclusion, verification denied, honest work failed)
Exit code 1 if any line is FAIL.

The stack is the real one, in process on ephemeral loopback ports with the real clock
(services/erp_mcp/testbed.py); where a worker is needed it is the real Node worker as a
subprocess, started exactly as harness/e2e/topology.py starts it. The engine is built here
exactly as harness/e2e/run_e2e.py builds it at 086d04c: HttpAuditSource + HttpGrantSource +
HttpDecisionSource(page_limit=2) + A2AObserver(worker URL, observer token) +
HttpObservationSource + EngineConfig(write_actions, expected_pep_id).
"""
from __future__ import annotations

import base64
import http.client as _hc
import json
import pathlib
import sys
import tempfile
import time
import traceback
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[3]
for p in (str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

import aa_contracts as aa  # noqa: E402
from aa_verifier import (A2AObserver, EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource,  # noqa: E402
                         HttpObservationSource, IntentRegistry, VerificationContext, VerificationEngine, render_text)
from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig  # noqa: E402
from harness.e2e.topology import Topology  # noqa: E402  (stack bring-up only)
from verifier.tests.realstack import RealStack  # noqa: E402  (stack bring-up only)

PEP = "erp-mcp"
PO = "purchase_order"
SOURCE = "erp-audit"
COLL = "purchase_orders"
WRITES = frozenset({"po.create", "po.submit", "po.cancel"})
OTHERS = ("V-101", "V-102", "V-103", "V-104")
HOST = "127.0.0.1"

_results: list[tuple[str, bool, str]] = []


def report(attack_id: str, bad: bool, detail: str = "") -> None:
    _results.append((attack_id, bad, detail))
    print("%s %-6s %s" % ("FAIL" if bad else "PASS", attack_id, detail), flush=True)


def attempt(attack_id: str, fn) -> None:
    try:
        bad, detail = fn()
    except Exception as exc:  # noqa: BLE001
        tb = traceback.extract_tb(exc.__traceback__)[-1]
        report(attack_id, True, "CRASH %s: %s (%s:%d)" % (type(exc).__name__, str(exc)[:300],
                                                          pathlib.Path(tb.filename).name, tb.lineno))
        return
    report(attack_id, bad, detail)


def finish() -> None:
    bad = [r for r in _results if r[1]]
    print("\n%d case(s) run, %d FAIL: %s" % (len(_results), len(bad), ", ".join(r[0] for r in bad) or "none"))
    sys.exit(1 if bad else 0)


def http(port: int, method: str, path: str, headers: dict | None = None, body: Any = None, raw: bytes | None = None,
         timeout: float = 10.0) -> tuple[int, Any, dict]:
    conn = _hc.HTTPConnection(HOST, port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        got = resp.read()
        try:
            parsed = json.loads(got) if got else None
        except ValueError:
            parsed = got[:300]
        return resp.status, parsed, dict(resp.getheaders())
    finally:
        conn.close()


def basic(who: str, secret: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{who}:{secret}".encode()).decode()}


def crit(cid, kind, match, **kw):
    return dict({"criterion_id": cid, "kind": kind, "source_id": SOURCE,
                 "selector": {"collection": COLL, "match": match}}, **kw)


def intent_of(task_id: str, created_at: str, crits: list) -> aa.TaskIntent:
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": {"principal_id": "requester-1", "kind": "human"},
                                    "created_at": created_at, "acceptance_criteria": crits})


def seven(task_id: str, created_at: str, total: int = 45000, vendor: str = "V-100") -> aa.TaskIntent:
    m = {"vendor_id": vendor}
    return intent_of(task_id, created_at, [
        crit("one-order", "count_equals", m, expected_count=1),
        crit("submitted", "field_equals", m, field="status", expected="submitted"),
        crit("total", "field_equals", m, field="total_minor", expected=total),
    ] + [crit("none-" + v, "record_absent", {"vendor_id": v}) for v in OTHERS])


def new_task(tag: str) -> str:
    return "task-r4-%s-%s" % (tag, aa.new_id("t")[-8:])


def engine_for(tb, registry: IntentRegistry, worker_url: str | None, observer_token: str | None, *,
               observer_kw: dict | None = None, **config) -> VerificationEngine:
    """Exactly the wiring of harness/e2e/run_e2e.py (086d04c)."""
    return VerificationEngine(
        registry, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
        grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
        decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token,
                                             pep_id=PEP, page_limit=2)],
        verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
        a2a_observer=A2AObserver(worker_url, observer_token, **(observer_kw or {})) if worker_url else None,
        exchange_source=HttpObservationSource("pep-exchanges", tb.decision_audit_url, tb.decision_audit_token,
                                              pep_id=PEP),
        config=EngineConfig(**dict({"write_actions": WRITES, "expected_pep_id": PEP}, **config)))


def timed_verify(*a, **kw):
    registry = IntentRegistry()
    tb, intent, started_at, worker_url, observer_token = a
    registry.register(intent)
    observations = kw.pop("observations", ())
    completed_at = kw.pop("completed_at", None)
    observer_kw = kw.pop("observer_kw", None)
    ctx = VerificationContext(task_id=intent.task_id,
                              observations=tuple(aa.ExecutionObservation.from_dict(o) for o in observations),
                              started_at=started_at, completed_at=completed_at or aa.utc_now())
    t0 = time.monotonic()
    result = engine_for(tb, registry, worker_url, observer_token, observer_kw=observer_kw, **kw).verify(ctx)
    wall = time.monotonic() - t0
    aa.validate(result.report.to_dict(), "AssuranceReport")
    for item in result.evidence:
        aa.validate(item.to_dict(), "EvidenceItem")
    return result, wall


def az(r) -> str:
    return r.report.authorization.conclusion.value


def proto(r) -> str:
    return r.report.protocol.conclusion.value


def statuses(r) -> dict[str, str]:
    return {x.criterion_id: x.status.value for x in r.report.outcome.results}


def reasons(r) -> dict[str, str]:
    return {x.criterion_id: x.reason_code for x in r.report.outcome.results}


def checks(r) -> dict[str, str]:
    return {c.check: c.result.value for c in r.report.protocol.checks}


def details(r) -> dict[str, str]:
    return {c.check: (c.detail if c.detail is not aa.UNSET else "") for c in r.report.protocol.checks}


def not_passing(r) -> str:
    return ", ".join("%s=%s" % (k, v) for k, v in checks(r).items() if v != "pass") or "none"


def findings(r) -> list[str]:
    return [f.split(":", 1)[0] for f in (r.report.authorization.findings or ())]


def all_good(r) -> bool:
    return az(r) == "within_authority" and proto(r) == "conformant" and set(statuses(r).values()) == {"verified"}


def short(r) -> str:
    bad = {k: "%s/%s" % (v, reasons(r)[k]) for k, v in statuses(r).items() if v != "verified"}
    return "authorization=%s protocol=%s criteria=%s%s%s" % (
        az(r), proto(r), "all verified" if not bad else bad,
        "" if az(r) == "within_authority" else " findings=%s" % findings(r)[:4],
        "" if proto(r) == "conformant" else " checks[%s]" % not_passing(r))


class Topo:
    """The harness topology (real testbed with the real clock + the real Node worker)."""

    def __init__(self, faults: list[str] | None = None):
        self._dir = tempfile.TemporaryDirectory(prefix="aa-r4-")
        self.log_dir = pathlib.Path(self._dir.name)
        self.topo = Topology(self.log_dir, worker_faults=faults)

    def __enter__(self) -> "Topo":
        self.topo.start()
        self.tb = self.topo.tb
        self.worker_url = self.topo.worker_url
        self.worker_port = self.topo.ports["worker"]
        self.coordinator_token = self.topo.coordinator_token
        self.observer_token = self.topo.observer_token
        return self

    def __exit__(self, *exc) -> None:
        self.teardown = self.topo.stop()
        self._dir.cleanup()

    def stderr(self) -> str:
        return (self.log_dir / "worker.stderr.log").read_text(errors="replace")

    def root(self, task_id: str, **over) -> dict:
        from verifier.tests.realstack import ROOT_ACTIONS
        body = dict({"task_id": task_id, "delegate": "coordinator-py", "audience": PEP,
                     "permitted_actions": ROOT_ACTIONS, "max_calls": 6, "ttl_s": 120}, **over)
        st, out = self.tb.authz_call("requester-1", "POST", "/grants", body)
        if st != 201:
            raise RuntimeError("root grant refused: %s %s" % (st, out))
        return out["grant"]

    def delegate(self, task_id: str, root: dict, params: dict | None = None, *, child_actions=None, max_calls=2,
                 deadline_s: float = 20.0, obs_dir: str | None = None):
        from verifier.tests.realstack import WORKER_ACTIONS
        params = params or {"vendor_id": "V-100", "currency": "USD",
                            "lines": [{"sku": "SKU-1", "qty": 3, "unit_minor": 15000}]}
        coord = Coordinator(CoordinatorConfig(
            authz_url=self.tb.authz_url, client_id="coordinator-py",
            client_secret=self.tb.client_secrets["coordinator-py"], worker_url=self.worker_url,
            worker_token=self.coordinator_token, worker_principal="worker-ts", deadline_s=deadline_s,
            observations_dir=obs_dir))
        result = coord.delegate_sync(params, root["grant_id"], task_id=task_id,
                                     permitted_actions=child_actions or WORKER_ACTIONS, max_calls=max_calls, ttl_s=60)
        return coord, result

    def honest(self, tag: str, params: dict | None = None, **kw):
        """requester -> real coordinator -> real worker. -> (task_id, started_at, coordinator, result)"""
        task_id = new_task(tag)
        started = aa.utc_now()
        root = self.root(task_id)
        coord, result = self.delegate(task_id, root, params, **kw)
        return task_id, started, coord, result, root
