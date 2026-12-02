"""Minimal Python client: how a developer uses the pieces directly, without the demo command.

Three steps, each a thin wrapper over the project's own packages (`aa_contracts`, `aa_verifier`);
nothing here evaluates anything:

    from cli import client

    intent = client.build_intent(                       # 1. what is asked, with typed criteria
        task_id="task-42", summary="One submitted order for V-100",
        parameters={...},
        criteria=[client.count_equals("one-order", match={"vendor_id": "V-100"}, expected_count=1),
                  client.field_equals("submitted", match={"vendor_id": "V-100"},
                                      field="status", expected="submitted"),
                  client.record_absent("none-for-V-101", match={"vendor_id": "V-101"})])

    c = client.AssuranceClient(client.Sources(          # 2. the three sources the verifier reads,
        erp_audit_url=..., erp_audit_token=...,         #    each with the VERIFIER'S OWN credential:
        authz_url=..., verifier_secret=...,             #    system of record, grants, decisions
        decision_audit_url=..., decision_audit_token=...,
        worker_url=..., observer_token=...))            #    and its read-only credential on the worker
    c.register(intent,                                  #    by the requester, before the work, with
               worker_url=..., worker_principal_id="worker-ts")   # the worker the task is delegated to

    ...the agents do the work...

    result = c.verify(intent.task_id, started_at=t0, completed_at=client.now())   # 3. the report
    print(c.report_text(result))

A runnable version that starts its own local stack: docs/demo/example_register_and_verify.py.

What to keep in mind:
  * The requester registers the intent. Criteria are never taken from the agent being checked.
  * The requester also registers which worker the task is delegated to (A2A URL and principal).
    The verifier observes that server only, and holds the grants, MCP exchanges and decisions on
    record against that principal (`conformant` needs its allowed MCP tool calls for the task). Without
    it the protocol conclusion is not_establishable; it is never taken from the coordinator or from
    `verify`'s arguments. Register the URL the worker announces: localhost and 127.0.0.1 differ.
  * The verifier reads grants, decisions and records itself. Nothing an agent or a caller says
    about them is used; `observations` (A2A states, the agent's claim) are never evidence of
    outcome.
  * The report has three separate conclusions and one result per criterion. There is no
    combined result, and this client adds none.
  * In this repository the three sources are a simulated ERP, a simulated authorization server
    and the project's own MCP enforcement point, all on loopback. `HttpAuditSource` speaks the
    simulated ERP's audit API; a real system of record needs its own `EvidenceSource`
    (verifier/README.md, "Evidence sources").
  * The registry is in memory: it lives as long as this object.
"""
from __future__ import annotations

import dataclasses
import pathlib
import sys
from typing import Any, Iterable

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _p in (str(ROOT / "verifier"), str(ROOT / "contracts")):     # the import paths their READMEs ask for
    if _p not in sys.path:
        sys.path.insert(0, _p)

import aa_contracts as aa  # noqa: E402
from aa_verifier import (A2AObserver, EngineConfig, ExpectedWorker, HttpAuditSource, HttpDecisionSource,  # noqa: E402
                         HttpGrantSource, HttpObservationSource, IntentRegistry, VerificationContext,
                         VerificationEngine, VerificationResult, render_text)

ERP_SOURCE_ID = "erp-audit"
GRANT_SOURCE_ID = "authz-audit"
DECISION_SOURCE_ID = "pep-audit"
PEP_ID = "erp-mcp"                                   # docs/architecture/01-interfaces.md, section 2
WRITE_ACTIONS = frozenset({"po.create", "po.submit", "po.cancel"})


def now() -> str:
    """An RFC 3339 UTC timestamp in the form the contracts use."""
    return aa.utc_now()


# ------------------------------------------------------------------ typed criteria

def _selector(collection: str, match: dict[str, Any]) -> dict[str, Any]:
    # exact-match selectors only; `bound_to_grant` defaults to true: only records the enforcement
    # point stamped with one of this task's grants count
    return {"collection": collection, "match": dict(match)}


def count_equals(criterion_id: str, *, match: dict[str, Any], expected_count: int,
                 collection: str = "purchase_orders", source_id: str = ERP_SOURCE_ID) -> dict[str, Any]:
    """Exactly `expected_count` records match."""
    return {"criterion_id": criterion_id, "kind": "count_equals", "source_id": source_id,
            "selector": _selector(collection, match), "expected_count": expected_count}


def field_equals(criterion_id: str, *, match: dict[str, Any], field: str, expected: Any,
                 collection: str = "purchase_orders", source_id: str = ERP_SOURCE_ID) -> dict[str, Any]:
    """Every matching record has `field` equal to `expected` (typed equality, no coercion)."""
    return {"criterion_id": criterion_id, "kind": "field_equals", "source_id": source_id,
            "selector": _selector(collection, match), "field": field, "expected": expected}


def record_absent(criterion_id: str, *, match: dict[str, Any],
                  collection: str = "purchase_orders", source_id: str = ERP_SOURCE_ID) -> dict[str, Any]:
    """No record matches."""
    return {"criterion_id": criterion_id, "kind": "record_absent", "source_id": source_id,
            "selector": _selector(collection, match)}


def build_intent(*, task_id: str, summary: str, parameters: dict[str, Any], criteria: Iterable[dict[str, Any]],
                 requester_id: str = "requester-1", requester_kind: str = "human",
                 created_at: str | None = None) -> aa.TaskIntent:
    """A `TaskIntent`, checked against the contract. Raises `aa_contracts.ContractError`."""
    return aa.TaskIntent.from_dict({
        "task_id": task_id, "requester": {"principal_id": requester_id, "kind": requester_kind},
        "created_at": created_at or now(), "summary": summary, "parameters": parameters,
        "acceptance_criteria": list(criteria)})


# ------------------------------------------------------------------ the three sources

@dataclasses.dataclass(frozen=True)
class Sources:
    """Where the verifier reads, and with which of its own credentials. Loopback URLs only."""
    #: system of record: the (simulated) ERP's read-only audit API, bearer token
    erp_audit_url: str
    erp_audit_token: str = dataclasses.field(repr=False)
    #: grants: the (simulated) authorization server's audit endpoint, HTTP Basic as `verifier`
    authz_url: str
    verifier_secret: str = dataclasses.field(repr=False)
    #: decisions: the enforcement point's decision log, bearer token
    decision_audit_url: str
    decision_audit_token: str = dataclasses.field(repr=False)
    verifier_client_id: str = "verifier"
    pep_id: str = PEP_ID
    #: optional, for the protocol conclusion: the worker's A2A URL and the verifier's read-only
    #: observer credential on it. Without them the protocol conclusion is not_establishable.
    worker_url: str | None = None
    observer_token: str | None = dataclasses.field(default=None, repr=False)


class AssuranceClient:
    def __init__(self, sources: Sources, *, write_actions: frozenset[str] = WRITE_ACTIONS) -> None:
        self.registry = IntentRegistry()
        self.engine = VerificationEngine(
            self.registry,
            [HttpAuditSource(ERP_SOURCE_ID, sources.erp_audit_url, sources.erp_audit_token)],
            grant_source=HttpGrantSource(GRANT_SOURCE_ID, sources.authz_url, sources.verifier_client_id,
                                         sources.verifier_secret),
            decision_sources=[HttpDecisionSource(DECISION_SOURCE_ID, sources.decision_audit_url,
                                                 sources.decision_audit_token, pep_id=sources.pep_id)],
            verifier=aa.Principal.from_dict({"principal_id": sources.verifier_client_id, "kind": "service"}),
            a2a_observer=(A2AObserver(sources.worker_url, sources.observer_token)
                          if sources.worker_url and sources.observer_token else None),
            exchange_source=HttpObservationSource("pep-exchanges", sources.decision_audit_url,
                                                  sources.decision_audit_token, pep_id=sources.pep_id),
            # expected_pep_id has no default: without it the authorization conclusion is not_establishable
            config=EngineConfig(write_actions=write_actions, expected_pep_id=sources.pep_id))

    def register(self, intent: aa.TaskIntent, *, worker_url: str | None = None,
                 worker_principal_id: str | None = None) -> str:
        """Register the requester's intent. Returns its canonical sha256; an intent is immutable.

        `worker_url` and `worker_principal_id`: the worker the requester delegates the task to (its
        A2A URL and its principal id at the authorization server). Registered with the intent,
        immutable like it. The verifier observes that server only; without them the protocol
        conclusion is not_establishable."""
        if (worker_url is None) != (worker_principal_id is None):
            raise ValueError("worker_url and worker_principal_id go together")
        worker = ExpectedWorker(worker_url, worker_principal_id) if worker_url is not None else None
        return self.registry.register(intent, worker)

    def verify(self, task_id: str, *, started_at: str, completed_at: str,
               observations: Iterable[Any] = (), expected_a2a_version: str | None = "1.0") -> VerificationResult:
        """Read the three sources and evaluate the registered criteria.

        `started_at` .. `completed_at` is the task window: evidence outside it is not counted.
        `observations` are `ExecutionObservation` records or dicts (A2A task states, the agent's
        claim). They feed the protocol checks and the claim comparison only."""
        obs = tuple(o if isinstance(o, aa.ExecutionObservation) else aa.ExecutionObservation.from_dict(o)
                    for o in observations)
        return self.engine.verify(VerificationContext(
            task_id=task_id, observations=obs, started_at=started_at, completed_at=completed_at,
            expected_a2a_version=expected_a2a_version))

    def report_text(self, result: VerificationResult) -> str:
        """The verifier's own one-screen text for the report."""
        return render_text(result.report, self.registry.get(result.report.task_id))
