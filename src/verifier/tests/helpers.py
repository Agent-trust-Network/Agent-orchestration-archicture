"""Builders shared by the verifier tests. One happy-path world; tests mutate copies of it."""
from __future__ import annotations

import copy

import aa_contracts as aa
import aa_verifier
from aa_verifier import (EngineConfig, ExpectedWorker, FakeSource, IntentRegistry, VerificationContext,
                         VerificationEngine)

TASK = "task-0001"
GRANT = "grant-0001"
ROOT_GRANT = "grant-root"
SELF_GRANT = "grant-self"
AUTHZ = "authz-audit"
PEP_AUDIT = "pep-audit"
OTHER_GRANT = "grant-9999"
SOURCE = "erp-audit"
PEP = "erp-mcp"
COLL = "purchase_orders"


def ts(sec: int, minute: int = 0, hour: int = 10) -> str:
    return f"2026-11-16T{hour:02d}:{minute:02d}:{sec:02d}Z"


T_NOT_BEFORE = ts(1)
T_DECISION = ts(2)
T_WRITE = ts(3)
T_COMPLETED = ts(10)
T_AS_OF = ts(11)
T_EXPIRES = ts(0, 5)
T_BEFORE = ts(0, 0, 9)          # an hour before the task

VERIFIER = {"principal_id": "svc:verifier", "kind": "service"}
WORKER = {"principal_id": "agent:worker-ts", "kind": "agent", "issuer": "authz-sim"}
COORD = {"principal_id": "agent:coordinator-py", "kind": "agent", "issuer": "authz-sim"}
ALICE = {"principal_id": "user:alice", "kind": "human", "issuer": "authz-sim"}

KINDS = ("record_exists", "record_absent", "count_equals", "field_equals", "field_in_range", "field_in_set")
ALL = frozenset(KINDS)
NEEDS_RECORD = ALL - {"record_absent"}


def record(**over) -> dict:
    rec = {"po_id": "PO-000001", "vendor_id": "V-100", "currency": "EUR", "total_minor": 42000,
           "status": "submitted", "created_at": T_DECISION, "updated_at": T_WRITE,
           "stamped_grant_id": GRANT, "stamped_task_id": TASK, "stamped_principal": WORKER["principal_id"],
           "version": 2}
    rec.update(over)
    return rec


def criteria(bound: bool | None = None) -> list[dict]:
    """One criterion per kind; criterion_id equals the kind. All verified in the happy world."""
    def sel(match):
        s = {"collection": COLL, "match": match}
        if bound is not None:
            s["bound_to_grant"] = bound
        return s
    vendor = {"vendor_id": "V-100"}
    return [
        {"criterion_id": "record_exists", "kind": "record_exists", "source_id": SOURCE, "selector": sel(vendor)},
        {"criterion_id": "record_absent", "kind": "record_absent", "source_id": SOURCE,
         "selector": sel({"status": "cancelled"})},
        {"criterion_id": "count_equals", "kind": "count_equals", "source_id": SOURCE, "selector": sel(vendor),
         "expected_count": 1},
        {"criterion_id": "field_equals", "kind": "field_equals", "source_id": SOURCE, "selector": sel(vendor),
         "field": "status", "expected": "submitted"},
        {"criterion_id": "field_in_range", "kind": "field_in_range", "source_id": SOURCE, "selector": sel(vendor),
         "field": "total_minor", "min": 0, "max": 50000},
        {"criterion_id": "field_in_set", "kind": "field_in_set", "source_id": SOURCE, "selector": sel(vendor),
         "field": "status", "allowed": ["submitted", "approved"]},
    ]


def intent(crits: list[dict] | None = None, task_id: str = TASK) -> aa.TaskIntent:
    return aa.TaskIntent.from_dict({"task_id": task_id, "requester": ALICE, "created_at": ts(0),
                                    "acceptance_criteria": crits if crits is not None else criteria()})


def grant(**over) -> aa.DelegationGrant:
    """One root grant from the requester straight to the worker (the smallest legal tree)."""
    d = {"grant_id": GRANT, "task_id": TASK, "delegator": ALICE, "delegate": WORKER, "audience": PEP,
         "permitted_actions": [{"action": "po.create", "resource_type": "purchase_order"},
                               {"action": "po.submit", "resource_type": "purchase_order"}],
         "not_before": T_NOT_BEFORE, "expires_at": T_EXPIRES, "revoked_at": None}
    d.update(over)
    return aa.DelegationGrant.from_dict(d)


def decision(decision_id: str = "dec-0001", **over) -> aa.PolicyDecision:
    d = {"decision_id": decision_id, "at": T_DECISION, "pep_id": PEP, "pdp": "cedar 4.x", "principal": WORKER,
         "grant_id": GRANT, "task_id": TASK, "action": "po.create",
         "resource": {"type": "purchase_order", "po_id": None, "vendor_id": "V-100", "currency": "EUR",
                      "total_minor": 42000},
         "decision": "allow", "stage": "policy", "reason_codes": ["policy.permit"]}
    d.update(over)
    return aa.PolicyDecision.from_dict(d)


def tree(self_minted: bool = False, **child_over) -> list[aa.DelegationGrant]:
    """requester -> coordinator (root), coordinator -> worker (GRANT); optionally the worker's own
    child of GRANT, delegated to itself (review F-01)."""
    out = [grant(grant_id=ROOT_GRANT, delegator=ALICE, delegate=COORD),
           grant(**dict({"delegator": COORD, "parent_grant_id": ROOT_GRANT}, **child_over))]
    if self_minted:
        out.append(grant(grant_id=SELF_GRANT, delegator=WORKER, delegate=WORKER, parent_grant_id=GRANT))
    return out


def grant_source(grants=None, *, as_of=None, **kw):
    return aa_verifier.FakeGrantSource([grant()] if grants is None else list(grants), source_id=AUTHZ,
                                       as_of=T_AS_OF if as_of is None else as_of, **kw)


def decision_source(decisions=None, *, as_of=None, **kw):
    """A fake enforcement-point audit endpoint holding `decisions` (default: the one happy-path allow)."""
    kw.setdefault("pep_id", PEP)
    return aa_verifier.FakeDecisionSource([decision()] if decisions is None else list(decisions),
                                          source_id=PEP_AUDIT, as_of=T_AS_OF if as_of is None else as_of, **kw)


def config(**kw) -> EngineConfig:
    """Engine configuration for the test world: the one enforcement point is the expected one."""
    kw.setdefault("fetch_timeout_s", 2.0)
    kw.setdefault("expected_pep_id", PEP)
    # AA-058: the fake authorization server records no call_counted events unless a test gives them
    kw.setdefault("authz_counts_calls", False)
    return EngineConfig(**kw)


_ANY = ("null", "boolean", "string", "number", "other")


def open_schema(*extra: str):
    """The ERP purchase order fields plus `extra`, every field allowed to hold any kind of value.
    For tests of the typed comparison itself, where the declared types must not get in the way."""
    names = set(aa_verifier.ERP_PURCHASE_ORDERS.fields) | set(extra)
    return {COLL: aa_verifier.CollectionSchema(fields={n: _ANY for n in names}, primary_key="po_id")}


def obs(kind: str, data: dict, at: str = ts(4), source_class: str = "observed_by_verifier",
        oid: str | None = None, task_id: str = TASK) -> aa.ExecutionObservation:
    return aa.ExecutionObservation.from_dict({
        "observation_id": oid or aa.new_id("obs"), "task_id": task_id, "at": at, "kind": kind,
        "source_class": source_class, "data": data})


def claim(state) -> aa.ExecutionObservation:
    return obs("agent_claim", {"claimed_state": state}, at=ts(5), source_class="self_reported")


def lifecycle() -> list[aa.ExecutionObservation]:
    return [obs("a2a_task_state", {"state": "submitted", "a2a_version": "1.0"}, at=ts(1)),
            obs("a2a_task_state", {"state": "working", "a2a_version": "1.0"}, at=ts(2)),
            obs("a2a_task_state", {"state": "completed", "a2a_version": "1.0"}, at=ts(4)),
            obs("mcp_exchange", {"method": "tools/call", "protocol_version": "2025-06-18"}, at=ts(2))]


_DEFAULT = object()


def context(*, grants=_DEFAULT, decisions=_DEFAULT, decisions_complete=True, observations=_DEFAULT,  # noqa: PLR0913
            started_at=T_NOT_BEFORE, completed_at=T_COMPLETED, task_id=TASK, **extra) -> VerificationContext:
    return VerificationContext(
        task_id=task_id,
        grants=tuple([grant()] if grants is _DEFAULT else grants),
        decisions=tuple([decision()] if decisions is _DEFAULT else decisions),
        decisions_complete=decisions_complete,
        observations=tuple(lifecycle() + [claim("completed")] if observations is _DEFAULT else observations),
        started_at=started_at, completed_at=completed_at, **extra)


def source(records=_DEFAULT, *, as_of=T_AS_OF, source_id=SOURCE, **kw) -> FakeSource:
    recs = [record()] if records is _DEFAULT else records
    return FakeSource(source_id, {COLL: copy.deepcopy(list(recs))}, as_of=as_of, **kw)


PEP_EXCHANGES = "pep-exchanges"
MCP_VERSION = "2026-07-28"


def exchange(decision_id: str | None = "dec-0001", *, task_id: str = TASK, at: str = T_DECISION, oid: str | None = None,
             **data) -> dict:
    """One `mcp_exchange` observation as the enforcement point serves it (AA-020): by default the
    tool call behind the happy-path allow decision."""
    d = {"pep_id": PEP, "seq": 1, "http_method": "POST", "http_status": 200, "protocol_version": MCP_VERSION,
         "method": "tools/call", "tool": "po_create", "mcp_method_header": True, "mcp_name_header": True,
         "bearer_presented": True, "token_fp": "0a1b2c3d", "decision_id": decision_id, "grant_id": GRANT,
         "principal_id": WORKER["principal_id"], "task_known": True, "task_attribution": "grant"}
    d.update(data)
    return {"observation_id": oid or aa.new_id("obs"), "task_id": task_id, "at": at, "kind": "mcp_exchange",
            "source_class": "enforcement_point", "data": d}


def exchange_source(exchanges=None, *, as_of=None, **kw):
    """A fake enforcement-point exchange log (default: the one exchange behind the happy-path allow)."""
    kw.setdefault("pep_id", PEP)
    return aa_verifier.FakeObservationSource([exchange()] if exchanges is None else list(exchanges),
                                             source_id=PEP_EXCHANGES, as_of=T_AS_OF if as_of is None else as_of, **kw)


def expected_worker(observer=None, *, url: str | None = None, principal_id: str | None = None) -> ExpectedWorker | None:
    """What the requester registers in the test world: the server the test's observer talks to,
    as the worker of the happy-path grant. None when the test has no observer and names no URL."""
    url = url if url is not None else getattr(observer, "base_url", None)
    return None if url is None else ExpectedWorker(url, principal_id or WORKER["principal_id"])


def engine(src=None, *, crits=None, sources=None, config=None, registry=None, grant_source=_DEFAULT,
           grants=None, decision_source=_DEFAULT, pep_log=None, observer=None, exchanges=None,
           worker=_DEFAULT) -> VerificationEngine:
    """`grant_source` is what the engine asks for the task's grants; by default a fake authorization
    server holding `grants` (or the one happy-path grant). `decision_source` is what it asks for
    the decision log; by default a fake enforcement point whose log is `pep_log` (or the one
    happy-path allow). Pass None for an engine that has none. `worker` (AA-046): what the requester
    registers as the task's worker; by default the observer's own server and the happy-path worker
    principal, None for a requester who registers none."""
    if registry is None:
        registry = IntentRegistry()
        registry.register(intent(crits), expected_worker(observer) if worker is _DEFAULT else worker)
    srcs = sources if sources is not None else [src if src is not None else source()]
    gs = globals()["grant_source"](grants) if grant_source is _DEFAULT else grant_source
    ds = globals()["decision_source"](pep_log) if decision_source is _DEFAULT else decision_source
    return VerificationEngine(registry, srcs, grant_source=gs, decision_sources=[] if ds is None else [ds],
                              verifier=aa.Principal.from_dict(VERIFIER), config=config or globals()["config"](),
                              a2a_observer=observer, exchange_source=exchanges)


def run(src=None, *, crits=None, ctx=None, sources=None, config=None, grant_source=_DEFAULT, grants=None,
        decision_source=_DEFAULT, pep_log=None, observer=None, exchanges=None, worker=_DEFAULT):
    """Legacy convenience kept for the AA-009 tests: when neither `grants` nor `grant_source` is
    given, the fake authorization server holds whatever the context lists; when neither `pep_log`
    nor `decision_source` is given, the fake enforcement point's log holds whatever the context
    lists (read as incomplete if the context says so). New tests pass `grants=` and `pep_log=`
    (what the servers hold) and may list something else in the context."""
    ctx = ctx if ctx is not None else context()
    if grants is None and grant_source is _DEFAULT:
        grants = list(ctx.grants)
    if pep_log is None and decision_source is _DEFAULT:
        decision_source = globals()["decision_source"](
            list(ctx.decisions), mode="ok" if ctx.decisions_complete else "incomplete")
    return engine(src, crits=crits, sources=sources, config=config, grant_source=grant_source,
                  grants=grants, decision_source=decision_source, pep_log=pep_log, observer=observer,
                  exchanges=exchanges, worker=worker).verify(ctx)


def findings(result) -> set[str]:
    return {f.split(":", 1)[0] for f in (result.report.authorization.findings or ())}


def az(result) -> str:
    return result.report.authorization.conclusion.value


def statuses(result) -> dict[str, str]:
    return {r.criterion_id: r.status.value for r in result.report.outcome.results}


def reasons(result) -> dict[str, str]:
    return {r.criterion_id: r.reason_code for r in result.report.outcome.results}


def by_id(result) -> dict[str, aa.CriterionResult]:
    return {r.criterion_id: r for r in result.report.outcome.results}


def assert_valid_report(testcase, result) -> None:
    aa.validate(result.report.to_dict(), "AssuranceReport")
    for ev in result.evidence:
        aa.validate(ev.to_dict(), "EvidenceItem")
    ev_ids = {e.evidence_id: e for e in result.evidence}
    for r in result.report.outcome.results:
        for eid in r.evidence_ids:
            testcase.assertIn(eid, ev_ids)
        if r.status.value == "verified":
            testcase.assertTrue(r.evidence_ids, f"{r.criterion_id} verified with no evidence")
            for eid in r.evidence_ids:
                testcase.assertTrue(ev_ids[eid].retrieval.complete)


def counted(decisions, grant_id: str | None = None) -> list[dict]:
    """The authorization server's `call_counted` audit events an honest enforcement point causes:
    one per allow decision, at the decision's time (AA-058)."""
    out = []
    for i, d in enumerate(decisions):
        d = d if isinstance(d, aa.PolicyDecision) else aa.PolicyDecision.from_dict(d)
        if d.decision is aa.Decision.ALLOW:
            out.append({"seq": i + 1, "at": d.at, "event": "call_counted", "actor": PEP,
                        "grant_id": grant_id or d.grant_id, "task_id": TASK, "calls_used": len(out) + 1})
    return out
