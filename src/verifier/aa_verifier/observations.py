"""What the protocol section rests on, gathered by the verifier itself (AA-019, AA-020).

`observe_a2a` runs the configured A2A observer and accepts only what an observer of the verifier
can produce: ExecutionObservation records of this task with source class `observed_by_verifier`.
`read_exchanges` reads the enforcement point's MCP exchange observations for the task through
the collector, so the read is an EvidenceItem of class `enforcement_point` like the decision
reads. Nothing a caller supplies is used by either."""
from __future__ import annotations

import datetime as dt
import threading
from dataclasses import dataclass
from typing import Any

import aa_contracts as aa

from .collect import Collected, Collector
from .http_source import OVER_TASK_CAP, exchange_problem, unattributed_problem
from .registry import normal_a2a_url
from .sources import MCP_EXCHANGES_COLLECTION, MCP_UNATTRIBUTED_COLLECTION

OBSERVED = aa.ObservationSourceClass.OBSERVED_BY_VERIFIER


@dataclass(frozen=True)
class A2AView:
    configured: bool                                     # an A2A observer is registered on the engine
    problem: str | None = None                           # why its output is not usable at all
    observations: tuple[aa.ExecutionObservation, ...] = ()
    #: the server that was observed: the one the requester registered for the task (AA-046). None
    #: when nothing was observed.
    observed_url: str | None = None

    def probes(self, name: str) -> list[aa.ExecutionObservation]:
        return [o for o in self.observations if o.data.get("probe") == name]

    def found_tasks(self) -> list[aa.ExecutionObservation]:
        """The `get_task` observations in which the worker returned the task."""
        return [o for o in self.probes("get_task") if o.data.get("ok") is True and o.data.get("found") is True]


NOT_REGISTERED = ("the requester registered no worker for this task; the verifier does not choose which server to "
                  "observe, so nothing was observed")


def observe_a2a(observer: Any, task_id: str, timeout_s: float, expected_url: str | None) -> A2AView:
    """`expected_url`: the A2A URL the requester registered for this task's worker (AA-046). The
    observer is run only if it is the observer of exactly that server: it is never pointed at a
    server by the caller, the coordinator or the worker."""
    if observer is None:
        return A2AView(configured=False, problem="no A2A observer is configured on the verifier")
    if expected_url is None:
        return A2AView(True, NOT_REGISTERED)
    try:
        observed = normal_a2a_url(getattr(observer, "base_url", None))
    except ValueError:
        observed = None
    if observed != normal_a2a_url(expected_url):
        # AA-051 (R5-05): both sides in the registry's normal form; what still differs is named
        return A2AView(True, f"the verifier's A2A observer is configured for another server than the one the "
                             f"requester registered for this task (observer: {str(observed)[:120]}; registered: "
                             f"{str(expected_url)[:120]}; one rule for both: scheme and host in lower case, the "
                             f"default port spelled out, no trailing slash, host names not resolved, so localhost "
                             f"and 127.0.0.1 are different servers); nothing was observed")
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = observer.observe(task_id)
        except BaseException as exc:                     # contained: an observer must never break the verifier
            box["raised"] = type(exc).__name__

    t = threading.Thread(target=run, name="aa-verifier-a2a-observer", daemon=True)
    t.start()
    t.join(timeout_s)
    if t.is_alive():
        return A2AView(True, f"the A2A observer did not finish within {timeout_s:g}s")
    if "raised" in box:
        return A2AView(True, f"the A2A observer raised {box['raised']}")
    got = box.get("value")
    if not isinstance(got, (list, tuple)):
        return A2AView(True, "the A2A observer returned something that is not a list of observations")
    for o in got:
        if not isinstance(o, aa.ExecutionObservation) or o.task_id != task_id or o.source_class is not OBSERVED \
                or not isinstance(o.data, dict):
            return A2AView(True, "the A2A observer returned a record that is not its own observation of this task")
        try:
            aa.canonical_json(o, allow_fractional=True)
        except aa.ContractError:
            return A2AView(True, "the A2A observer returned a record that is not canonical JSON")
    return A2AView(True, None, tuple(got), observed_url=expected_url)


@dataclass(frozen=True)
class ExchangeView:
    configured: bool                                     # an exchange source is registered on the engine
    complete: bool                                       # the read was whole, well formed and fresh
    exchanges: tuple[aa.ExecutionObservation, ...] = ()
    problem: str | None = None
    source_id: str | None = None
    evidence_id: str | None = None
    #: AA-050 (R5-03): not whole only because the task itself made more requests than the
    #: enforcement point keeps per task; `exchanges` are the records it kept (each checked)
    partial: bool = False


@dataclass(frozen=True)
class UnattributedView:
    """What the enforcement point says about the MCP requests it could not attribute to any task
    in the minutes the task window touches (AA-045). Information: never a failure of the task."""
    read: bool                                           # the counts were read whole
    total: int = 0
    by_reason: tuple[tuple[str, int], ...] = ()
    problem: str | None = None
    evidence_id: str | None = None

    @property
    def unresolved(self) -> int:
        """Requests that carried a bearer token the enforcement point could not ask the
        authorization server about: they may be this task's."""
        return dict(self.by_reason).get("token_not_resolved", 0)


def read_unattributed(source: Any, collector: Collector, started_at: dt.datetime | None,
                      completed_at: dt.datetime | None) -> UnattributedView:
    if source is None or started_at is None or completed_at is None:
        return UnattributedView(False, problem="not read: no exchange source, or no valid task window")

    def check(records: list[dict]) -> str | None:
        for i, rec in enumerate(records):
            problem = unattributed_problem(rec)
            if problem is not None:
                return f"record {i + 1} {problem}"
        return None
    got = collector.fetch(source.source_id, {"collection": MCP_UNATTRIBUTED_COLLECTION,
                                             "from": aa.format_ts(started_at), "to": aa.format_ts(completed_at)},
                          check=check)
    if not got.ok:
        return UnattributedView(False, evidence_id=got.evidence_id,
                                problem=f"{got.failure}: {got.item.retrieval.error}")
    reasons: dict[str, int] = {}
    for rec in got.item.records:
        for reason, n in rec["by_reason"].items():
            reasons[reason] = reasons.get(reason, 0) + n
    return UnattributedView(True, sum(r["total"] for r in got.item.records), tuple(sorted(reasons.items())),
                            evidence_id=got.evidence_id)


def read_exchanges(task_id: str, source: Any, collector: Collector, completed_at: dt.datetime | None,
                   since: dt.datetime | None = None) -> ExchangeView:
    """`since`: the moment before which the task cannot have made a request (the earliest
    `not_before` of its grants, from the authorization server), passed to the enforcement point so
    that it can tell a task it never saw from one it may have evicted (AA-045)."""
    if source is None:
        return ExchangeView(False, False, problem="no MCP exchange source is configured on the verifier")
    source_id, pep_id = source.source_id, getattr(source, "pep_id", None)

    def check(records: list[dict]) -> str | None:
        for i, rec in enumerate(records):
            problem = exchange_problem(rec, task_id)
            if problem is not None:
                return f"record {i + 1} {problem}"
            if rec["data"].get("pep_id") != pep_id:
                return f"record {i + 1} is not from the expected enforcement point"
        return None

    query = {"collection": MCP_EXCHANGES_COLLECTION, "task_id": task_id}
    if since is not None:
        query["since"] = aa.format_ts(since)
    got: Collected = collector.fetch(source_id, query, check=check)
    error = got.item.retrieval.error if got.item.retrieval.error is not aa.UNSET else None
    if got.failure == "truncated" and isinstance(error, str) and OVER_TASK_CAP in error and got.records \
            and check(list(got.records)) is None:
        return ExchangeView(True, False, tuple(aa.ExecutionObservation.from_dict(r) for r in got.records),
                            source_id=source_id, evidence_id=got.evidence_id, partial=True,
                            problem=f"the enforcement point did not keep every record of this task: {error[:300]}")
    if not got.ok:
        return ExchangeView(True, False, source_id=source_id, evidence_id=got.evidence_id,
                            problem=f"the exchange read from {source_id} was not usable "
                                    f"({got.failure}: {got.item.retrieval.error})")
    if completed_at is not None and aa.parse_ts(got.as_of) < completed_at:
        return ExchangeView(True, False, source_id=source_id, evidence_id=got.evidence_id,
                            problem=f"the exchange log from {source_id} is as of {got.as_of}, before the verifier "
                                    f"began collecting")
    return ExchangeView(True, True, tuple(aa.ExecutionObservation.from_dict(r) for r in got.item.records),
                        source_id=source_id, evidence_id=got.evidence_id)
