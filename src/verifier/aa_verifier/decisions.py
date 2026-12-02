"""The task's decisions, read by the verifier itself from the enforcement point (AA-034).

Nothing a caller says about decisions is used here. The log is asked for the task's decisions
by task id and, for every grant of the task's grant tree, by grant id (an allow under a task
grant that names another task, or none, is found that way). Every read is an EvidenceItem of
class `enforcement_point`. Every read must be whole, every record a PolicyDecision that matches
the filter asked for, and no read may be older than the moment the verifier began collecting;
otherwise the log is *not complete* and the authorization conclusion is `not_establishable`.

The reads are merged and de-duplicated by `decision_id`. The same decision arriving through
two reads is the expected case. The same id twice in one read with the same content is reported
and counted once. The same id with different content, anywhere, is a malformed log."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Any

import aa_contracts as aa

from .collect import Collected, Collector
from .sources import DECISIONS_COLLECTION


@dataclass(frozen=True)
class DecisionView:
    configured: bool                                    # a decision source is registered on the engine
    complete: bool                                      # every read was whole, well formed and fresh
    decisions: tuple[aa.PolicyDecision, ...] = ()       # merged, one per decision_id, first seen first
    repeated: tuple[str, ...] = ()                      # ids delivered twice in one read, same content
    conflicting: tuple[str, ...] = ()                   # ids that occur with different content
    problem: str | None = None                          # why the log is not complete
    source_id: str | None = None
    pep_id: str | None = None
    evidence_ids: tuple[str, ...] = ()
    #: the grant tree was too large (or unknown): the log was asked by task id only
    by_grant_skipped: bool = False


def _check(key: str, wanted: str):
    def check(records: list[dict]) -> str | None:
        for i, rec in enumerate(records):
            try:
                aa.PolicyDecision.from_dict(rec)
            except aa.ContractError as exc:
                return f"record {i + 1} is not a PolicyDecision ({exc.message[:120]})"
            if rec.get(key) != wanted:
                return f"record {i + 1} does not match the requested {key}"
        return None
    return check


def _body(decision: aa.PolicyDecision) -> Any:
    try:
        return aa.canonical_json(decision, allow_fractional=True)
    except aa.ContractError:
        return object()                                 # cannot be compared: never equal to another


def read_decisions(task_id: str, source: Any, collector: Collector, completed_at: dt.datetime | None,
                   grant_ids: tuple[str, ...], by_grant: bool) -> DecisionView:
    """`source` is the engine's decision source or None. `by_grant` is False when the grant tree
    is unknown or too large to be asked grant by grant."""
    if source is None:
        return DecisionView(configured=False, complete=False,
                            problem="no decision source is configured on the verifier; the enforcement point's "
                                    "decision log was not read")
    source_id = source.source_id
    queries = [("task_id", task_id)] + ([("grant_id", g) for g in grant_ids] if by_grant else [])
    first: dict[str, tuple[aa.PolicyDecision, Any]] = {}
    repeated: list[str] = []
    conflicting: list[str] = []
    evidence: list[str] = []
    problem: str | None = None
    for key, wanted in queries:
        got: Collected = collector.fetch(source_id, {"collection": DECISIONS_COLLECTION, key: wanted},
                                         check=_check(key, wanted))
        evidence.append(got.evidence_id)
        if not got.ok:
            if problem is None:
                problem = (f"the decision read from {source_id} for {key} {wanted[:80]} was not usable "
                           f"({got.failure}: {got.item.retrieval.error})")
            continue
        if completed_at is not None and aa.parse_ts(got.as_of) < completed_at:
            if problem is None:
                problem = (f"the decision log from {source_id} is as of {got.as_of}, before the verifier began "
                           f"collecting; a decision made later would be missing")
            continue
        in_this_read: set[str] = set()
        for rec in got.item.records:
            d = aa.PolicyDecision.from_dict(rec)
            body = _body(d)
            seen = first.get(d.decision_id)
            if seen is None:
                first[d.decision_id] = (d, body)
            elif seen[1] != body:
                if d.decision_id not in conflicting:
                    conflicting.append(d.decision_id)
            elif d.decision_id in in_this_read and d.decision_id not in repeated:
                repeated.append(d.decision_id)
            in_this_read.add(d.decision_id)
    return DecisionView(configured=True, complete=problem is None, decisions=tuple(d for d, _ in first.values()),
                        repeated=tuple(repeated), conflicting=tuple(conflicting), problem=problem,
                        source_id=source_id, pep_id=getattr(source, "pep_id", None), evidence_ids=tuple(evidence),
                        by_grant_skipped=not by_grant)
