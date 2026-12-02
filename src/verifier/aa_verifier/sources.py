"""Evidence source interface and the programmable fake used in tests."""
from __future__ import annotations

import copy
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol, runtime_checkable

import aa_contracts as aa

#: the stamp the enforcement point writes on every record (ADR-004)
STAMP_FIELD = "stamped_grant_id"
#: the task the stamped grant belongs to, as the system of record wrote it (used only as a second check)
TASK_STAMP_FIELD = "stamped_task_id"
#: the two things a GrantSource is asked for
GRANTS_COLLECTION = "grants"
GRANT_EVENTS_COLLECTION = "grant_events"
#: the one thing a DecisionSource is asked for
DECISIONS_COLLECTION = "decisions"
#: the collection name of the enforcement point's MCP exchange observations (AA-020)
MCP_EXCHANGES_COLLECTION = "mcp_exchanges"
#: AA-045: per-minute counts of the MCP requests the enforcement point could not attribute to a task
MCP_UNATTRIBUTED_COLLECTION = "mcp_unattributed"
#: capability names a system-of-record source may declare with `pushdown(collection)`, next to
#: the names of the fields it can filter on with equality (AA-035)
CAP_UPDATED_AFTER = "updated_after"
CAP_MONOTONE = "monotone"

_KINDS = frozenset({"null", "boolean", "string", "number", "other"})


@dataclass(frozen=True)
class CollectionSchema:
    """What a source declares about one collection: every field a record can have, with the value
    kinds (`compare.kind_of`) that field can hold, and the field that identifies a record.
    A criterion that names a field outside this list, or a value of a kind the field never
    holds, can never be satisfied and is refused (review F-05)."""
    fields: Mapping[str, tuple[str, ...]]
    primary_key: str | None = None

    def __post_init__(self) -> None:
        fields = {}
        for name, kinds in dict(self.fields).items():
            kinds = (kinds,) if isinstance(kinds, str) else tuple(kinds)
            if not isinstance(name, str) or not kinds or not set(kinds) <= _KINDS:
                raise ValueError(f"field {name!r}: kinds must be drawn from {sorted(_KINDS)}")
            fields[name] = kinds
        if self.primary_key is not None and self.primary_key not in fields:
            raise ValueError("primary_key must be a declared field")
        object.__setattr__(self, "fields", MappingProxyType(fields))


#: the simulated ERP's purchase order, as `services/sor_erp` serves it on /audit/purchase-orders
ERP_PURCHASE_ORDERS = CollectionSchema(primary_key="po_id", fields={
    "po_id": ("string",), "vendor_id": ("string",), "currency": ("string",), "total_minor": ("number",),
    "lines": ("other",), "status": ("string",), "idempotency_key": ("string", "null"),
    "created_at": ("string",), "updated_at": ("string",), "stamped_grant_id": ("string",),
    "stamped_task_id": ("string",), "stamped_principal": ("string",), "version": ("number",)})
DEFAULT_SCHEMAS: Mapping[str, CollectionSchema] = MappingProxyType({"purchase_orders": ERP_PURCHASE_ORDERS})


def schema_of(source: Any, collection: str) -> CollectionSchema | None:
    """The source's declaration for a collection, or None. Contained: a source that raises or
    answers something else has declared nothing."""
    describe = getattr(source, "describe", None)
    if not callable(describe):
        return None
    try:
        got = describe(collection)
    except Exception:                                   # noqa: BLE001
        return None
    return got if isinstance(got, CollectionSchema) else None


@dataclass(frozen=True)
class SourceResult:
    """What a source reports for one query. Deliberately unvalidated: the collector checks every
    field and treats any deviation as an incomplete read."""
    records: Any
    complete: Any
    error: Any = None
    as_of: Any = None
    method: Any = "fetch"
    snapshot_version: Any = None
    #: True when the source itself said the answer is cut short (`complete=false`, nothing failed)
    truncated: Any = False
    #: True when the read was given up because it would hold more pages, records or bytes than
    #: the verifier accepts for one read (`complete=false`). Nothing else failed.
    over_budget: Any = False
    #: True when the read is whole but the source's snapshot version moved between its pages and
    #: the query allowed that (`consistency: monotone`)
    snapshot_moved: Any = False


@runtime_checkable
class EvidenceSource(Protocol):
    """A registered place the verifier reads records from with its own credential.

    `fetch(query)` takes `{"collection": str}` or `{"collection": str, "stamped_grant_id": str}`
    and returns a SourceResult. `complete` must be False whenever the read failed, was truncated
    or had an unexpected shape. A source should not raise; if it does, the collector contains it.

    Optional (AA-035): `pushdown(collection)` returns the names of the fields the source can
    filter on with string equality, plus `updated_after` and `monotone` if it supports them. Only
    a source that declares them is sent the query keys `where: {field: string}`,
    `updated_after: <RFC 3339>` (records changed after that time) and `consistency: "monotone"`
    (the read is an existence check: a snapshot that moves between pages is acceptable as long
    as every record that existed when the first page was read is returned once). A source
    without `pushdown` is asked for the whole collection, as before."""
    source_id: str
    source_class: aa.EvidenceSourceClass

    def fetch(self, query: dict) -> SourceResult: ...

    def describe(self, collection: str) -> CollectionSchema | None: ...


@runtime_checkable
class GrantSource(Protocol):
    """The authorization server's audit view, read with the verifier's own credential.

    `fetch({"collection": "grants", "task_id": t})` returns every DelegationGrant the server
    holds for the task: the whole tree, children minted by any delegate included.
    `fetch({"collection": "grant_events", "task_id": t})` returns the server's audit events for
    the task; only `grant_approved` events are used. Same SourceResult rules as EvidenceSource."""
    source_id: str
    source_class: aa.EvidenceSourceClass        # must be AUTHORIZATION_SERVER

    def fetch(self, query: dict) -> SourceResult: ...


@runtime_checkable
class DecisionSource(Protocol):
    """The enforcement point's decision log, read with the verifier's own credential (AA-034).

    `fetch({"collection": "decisions", "task_id": t})` returns every PolicyDecision the
    enforcement point logged for the task; `fetch({"collection": "decisions", "grant_id": g})`
    every one it logged under that grant. Same SourceResult rules as EvidenceSource."""
    source_id: str
    source_class: aa.EvidenceSourceClass        # must be ENFORCEMENT_POINT
    pep_id: str                                 # the enforcement point whose log this is

    def fetch(self, query: dict) -> SourceResult: ...


def capabilities(source: Any, collection: Any) -> frozenset[str]:
    """What the source declares with `pushdown(collection)`; nothing if it has no such method,
    raises, or answers something that is not a collection of names."""
    fn = getattr(source, "pushdown", None)
    if not callable(fn) or not isinstance(collection, str):
        return frozenset()
    try:
        got = fn(collection)
        return frozenset(c for c in got if isinstance(c, str))
    except Exception:                                   # noqa: BLE001
        return frozenset()


def _shaped(mode: str, records: list, as_of: Any, error: str, method: str) -> Any:
    if mode == "malformed_none":
        return None
    if mode == "malformed_dict":
        return {"records": records, "complete": True, "error": None, "as_of": as_of}
    if mode == "malformed_records":
        return SourceResult({"items": records}, True, None, as_of, method)
    if mode == "malformed_item":
        return SourceResult(records + ["not-an-object"], True, None, as_of, method)
    if mode == "malformed_complete":
        return SourceResult(records, "true", None, as_of, method)
    if mode == "complete_with_error":
        return SourceResult(records, True, error, as_of, method)
    if mode == "incomplete":
        return SourceResult(records, False, None, as_of, method)
    if mode == "truncated":
        return SourceResult(records, False, "source reported a truncated answer", as_of, method, truncated=True)
    if mode == "task_cap":                                 # AA-050: what the enforcement point says of a task's own overflow
        return SourceResult(records, False, "page 1: the enforcement point reported a truncated answer (complete=false, "
                            "no next_cursor): 7 of this task's own exchange records were not kept: the task made more "
                            "requests than the enforcement point keeps per task (200)", as_of, method, truncated=True)
    if mode == "error":
        return SourceResult([], False, error, None, method)
    if mode == "over_budget":
        return SourceResult([], False, "over budget: more records than one read may hold", None, method,
                            over_budget=True)
    if mode in ("ok", "slow"):
        return SourceResult(records, True, None, as_of, method)
    raise ValueError(f"unknown fake source mode {mode!r}")


class FakeGrantSource:
    """In-memory authorization server audit view for tests: the way to inject grants.

    `grants` are DelegationGrant records (or dicts); `events` are audit event dicts.
    `extra_records` are appended to every grants answer unfiltered (faulty server).
    mode / events_mode: the FakeSource modes, for the grants read and the events read."""
    source_class = aa.EvidenceSourceClass.AUTHORIZATION_SERVER

    def __init__(self, grants: Any, *, as_of: Any, source_id: str = "authz-audit", events: Any = (),
                 mode: str = "ok", events_mode: str = "ok", error: str = "simulated failure", delay_s: float = 0.0,
                 honest_filter: bool = True, extra_records: Any = (),
                 hook: Callable[[dict, Any], Any] | None = None) -> None:
        self.source_id = source_id
        self.grants = [g.to_dict() if isinstance(g, aa.DelegationGrant) else g for g in grants]
        self.events = list(events)
        self.as_of = as_of
        self.mode, self.events_mode = mode, events_mode
        self.error, self.delay_s, self.honest_filter = error, delay_s, honest_filter
        self.extra_records = list(extra_records)
        self.hook = hook
        self.calls: list[dict] = []

    def fetch(self, query: dict) -> Any:
        self.calls.append(copy.deepcopy(query))
        events = query.get("collection") == GRANT_EVENTS_COLLECTION
        mode = self.events_mode if events else self.mode
        if mode == "raises":
            raise RuntimeError(self.error)
        if mode == "slow":
            time.sleep(self.delay_s)
        rows = copy.deepcopy(self.events if events else self.grants)
        if self.honest_filter:
            rows = [r for r in rows if isinstance(r, dict) and r.get("task_id") == query.get("task_id")]
        if not events:
            rows += copy.deepcopy(self.extra_records)
        result = _shaped(mode, rows, self.as_of, self.error, "fake.audit_events" if events else "fake.audit_grants")
        if self.hook is not None:
            result = self.hook(query, result)
        return result


class FakeSource:
    """Programmable in-memory source for tests.

    mode: ok | incomplete | truncated | error | raises | slow | malformed_none | malformed_dict |
          malformed_records | malformed_item | malformed_complete | complete_with_error
    honest_filter=False returns every record of the collection whatever was asked for.
    hook(query, result) may replace the result last (per-query faults, dishonest answers).
    schemas: collection -> CollectionSchema; by default the ERP purchase_orders declaration.
    pushdown: what `pushdown()` declares for every collection (None: the source has no filters
    beyond the grant stamp and declares nothing).
    max_records: an answer that would hold more records is given up as over budget."""

    def __init__(self, source_id: str, collections: dict[str, list[dict]], *, as_of: Any,
                 source_class: str = "system_of_record", mode: str = "ok", error: str = "simulated failure",
                 delay_s: float = 0.0, honest_filter: bool = True,
                 hook: Callable[[dict, SourceResult], Any] | None = None,
                 schemas: Mapping[str, CollectionSchema] | None = None,
                 pushdown: Any = ("vendor_id", "status", "po_id", CAP_UPDATED_AFTER, CAP_MONOTONE),
                 max_records: int | None = None) -> None:
        self.source_id = source_id
        self.source_class = aa.EvidenceSourceClass(source_class)
        self.collections = collections
        self.as_of = as_of
        self.mode = mode
        self.error = error
        self.delay_s = delay_s
        self.honest_filter = honest_filter
        self.hook = hook
        self.schemas = dict(DEFAULT_SCHEMAS if schemas is None else schemas)
        self.max_records = max_records
        self.calls: list[dict] = []
        if pushdown is None:
            self.pushdown = None                        # not callable: declares nothing
        else:
            declared = frozenset(pushdown)
            self.pushdown = lambda collection: declared

    def describe(self, collection: str) -> CollectionSchema | None:
        return self.schemas.get(collection)

    @staticmethod
    def _changed_after(record: Any, when: Any) -> bool:
        try:
            return aa.parse_ts(record.get("updated_at")) > aa.parse_ts(when)
        except (aa.ContractError, AttributeError):
            return True                                 # no usable time: shown, never hidden

    def fetch(self, query: dict) -> Any:
        self.calls.append(copy.deepcopy(query))
        mode = self.mode
        if mode == "raises":
            raise RuntimeError(self.error)
        if mode == "slow":
            time.sleep(self.delay_s)
        records = copy.deepcopy(self.collections.get(query.get("collection"), []))
        if self.honest_filter and STAMP_FIELD in query:
            records = [r for r in records if isinstance(r, dict)
                       and type(r.get(STAMP_FIELD)) is str and r[STAMP_FIELD] == query[STAMP_FIELD]]
        if self.honest_filter and isinstance(query.get("where"), dict):
            records = [r for r in records if isinstance(r, dict)
                       and all(type(r.get(k)) is str and r[k] == v for k, v in query["where"].items())]
        if self.honest_filter and CAP_UPDATED_AFTER in query:
            records = [r for r in records if self._changed_after(r, query[CAP_UPDATED_AFTER])]
        if self.max_records is not None and len(records) > self.max_records and mode in ("ok", "slow"):
            result = _shaped("over_budget", [], self.as_of, self.error, "fake.fetch")
        else:
            result = _shaped(mode, records, self.as_of, self.error, "fake.fetch")
        if self.hook is not None:
            result = self.hook(query, result)
        return result


class FakeDecisionSource:
    """In-memory enforcement-point audit endpoint for tests: the way to inject the decision log.

    `decisions` are PolicyDecision records (or dicts). mode: the FakeSource modes.
    honest_filter=False returns the whole log whatever task or grant was asked for.
    hook(query, result) may replace the result last."""
    source_class = aa.EvidenceSourceClass.ENFORCEMENT_POINT

    def __init__(self, decisions: Any, *, as_of: Any, pep_id: str = "erp-mcp", source_id: str = "pep-audit",
                 mode: str = "ok", error: str = "simulated failure", delay_s: float = 0.0,
                 honest_filter: bool = True, hook: Callable[[dict, Any], Any] | None = None) -> None:
        self.source_id = source_id
        self.pep_id = pep_id
        self.decisions = [d.to_dict() if isinstance(d, aa.PolicyDecision) else d for d in decisions]
        self.as_of = as_of
        self.mode, self.error, self.delay_s, self.honest_filter = mode, error, delay_s, honest_filter
        self.hook = hook
        self.calls: list[dict] = []

    def fetch(self, query: dict) -> Any:
        self.calls.append(copy.deepcopy(query))
        if self.mode == "raises":
            raise RuntimeError(self.error)
        if self.mode == "slow":
            time.sleep(self.delay_s)
        rows = copy.deepcopy(self.decisions)
        if self.honest_filter:
            rows = [r for r in rows if isinstance(r, dict)
                    and all(r.get(k) == query[k] for k in ("task_id", "grant_id") if k in query)]
        result = _shaped(self.mode, rows, self.as_of, self.error, "fake.audit_decisions")
        if self.hook is not None:
            result = self.hook(query, result)
        return result


class FakeObservationSource:
    """In-memory enforcement-point exchange log for tests (AA-020): the way to inject `mcp_exchange`
    observations. `observations` are ExecutionObservation records (or dicts). mode: the FakeSource
    modes. honest_filter=False returns everything whatever task was asked for. `unattributed`
    (AA-045): the per-minute records served for the collection `mcp_unattributed`
    (`{"minute", "total", "by_reason", "by_version"}`), `unattributed_mode` their mode."""
    source_class = aa.EvidenceSourceClass.ENFORCEMENT_POINT

    def __init__(self, observations: Any, *, as_of: Any, pep_id: str = "erp-mcp", source_id: str = "pep-exchanges",
                 mode: str = "ok", error: str = "simulated failure", delay_s: float = 0.0,
                 honest_filter: bool = True, hook: Callable[[dict, Any], Any] | None = None,
                 unattributed: Any = (), unattributed_mode: str = "ok") -> None:
        self.source_id = source_id
        self.pep_id = pep_id
        self.unattributed, self.unattributed_mode = list(unattributed), unattributed_mode
        self.observations = [o.to_dict() if isinstance(o, aa.ExecutionObservation) else o for o in observations]
        self.as_of = as_of
        self.mode, self.error, self.delay_s, self.honest_filter = mode, error, delay_s, honest_filter
        self.hook = hook
        self.calls: list[dict] = []

    def fetch(self, query: dict) -> Any:
        self.calls.append(copy.deepcopy(query))
        if self.mode == "raises":
            raise RuntimeError(self.error)
        if self.mode == "slow":
            time.sleep(self.delay_s)
        if query.get("collection") == MCP_UNATTRIBUTED_COLLECTION:
            result = _shaped(self.unattributed_mode, copy.deepcopy(self.unattributed), self.as_of, self.error,
                             "fake.audit_mcp_unattributed")
            return self.hook(query, result) if self.hook is not None else result
        rows = copy.deepcopy(self.observations)
        if self.honest_filter and "task_id" in query:
            rows = [r for r in rows if isinstance(r, dict) and r.get("task_id") == query["task_id"]]
        result = _shaped(self.mode, rows, self.as_of, self.error, "fake.audit_mcp_exchanges")
        if self.hook is not None:
            result = self.hook(query, result)
        return result
