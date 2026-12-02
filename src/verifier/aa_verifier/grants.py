"""The task's grants, read by the verifier itself from the authorization server (AA-026).

Nothing a caller says about grants is used here. The read must be whole, every record must be a
DelegationGrant of this task with a unique id, and the snapshot must not predate the moment the
verifier began collecting; otherwise the grants are *not established* and every grant-bound
criterion and the authorization conclusion are `not_establishable`."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

import aa_contracts as aa

from . import reason_codes as rc
from .collect import Collected, Collector
from .sources import GRANT_EVENTS_COLLECTION, GRANTS_COLLECTION

APPROVAL_EVENT = "grant_approved"
#: the authorization server's audit event for a grant redeemed for a token (AA-046)
REDEMPTION_EVENT = "token_issued"


@dataclass(frozen=True)
class GrantView:
    established: bool
    grants: tuple[aa.DelegationGrant, ...] = ()        # every grant of the task, in the server's order
    problem: str | None = None                         # why the grants are not established
    evidence_id: str | None = None                     # the EvidenceItem of the read, if one was made
    source_id: str | None = None
    as_of: str | None = None
    by_id: dict[str, aa.DelegationGrant] = field(default_factory=dict)
    #: not established only because the authorization server's answer is larger than one read may be
    over_budget: bool = False

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(sorted(self.by_id))

    @property
    def earliest_not_before(self) -> dt.datetime | None:
        """No grant of the task could be used before this moment."""
        times = [aa.parse_ts(g.not_before) for g in self.grants]
        return min(times) if times else None

    def chain(self, grant_id: str) -> tuple[list[aa.DelegationGrant], str | None]:
        """The grant and its ancestors, nearest first, and why the walk stopped early:
        None (reached a root), "missing:<id>" or "cycle"."""
        out: list[aa.DelegationGrant] = []
        seen: set[str] = set()
        cur: Any = grant_id
        while True:
            g = self.by_id.get(cur) if type(cur) is str else None
            if g is None:
                return out, f"missing:{cur}"
            if g.grant_id in seen:
                return out, "cycle"
            out.append(g)
            seen.add(g.grant_id)
            if type(g.parent_grant_id) is not str:
                return out, None
            cur = g.parent_grant_id


def _grant_check(task_id: str):
    def check(records: list[dict]) -> str | None:
        seen: set[str] = set()
        for i, rec in enumerate(records):
            try:
                g = aa.DelegationGrant.from_dict(rec)
            except aa.ContractError as exc:
                return f"record {i + 1} is not a DelegationGrant ({exc.message[:120]})"
            if g.task_id != task_id:
                return f"record {i + 1} is a grant of another task"
            if g.grant_id in seen:
                return f"grant id {g.grant_id[:80]!r} occurs more than once"
            seen.add(g.grant_id)
        return None
    return check


def establish_grants(task_id: str, source_id: str | None, collector: Collector,
                     completed_at: dt.datetime | None, *, again: bool = False) -> GrantView:
    """`again`: ask the authorization server anew although the list was read before (AA-042: the
    re-read after the record and decision reads)."""
    if source_id is None:
        return GrantView(established=False, problem="no grant source is configured on the verifier; the task's "
                                                    "grants were not read from the authorization server")
    got: Collected = collector.fetch(source_id, {"collection": GRANTS_COLLECTION, "task_id": task_id},
                                     check=_grant_check(task_id), fresh=again)
    base = dict(evidence_id=got.evidence_id, source_id=source_id)
    if not got.ok:
        return GrantView(established=False, over_budget=got.over_budget,
                         problem=f"the grant read from {source_id} was not usable "
                                 f"({got.failure}: {got.item.retrieval.error})", **base)
    if completed_at is not None and aa.parse_ts(got.as_of) < completed_at:
        return GrantView(established=False, as_of=got.as_of, **base,
                         problem=f"the grant list from {source_id} is as of {got.as_of}, before the verifier "
                                 f"began collecting; a grant minted later would be missing")
    grants = tuple(aa.DelegationGrant.from_dict(r) for r in got.item.records)
    return GrantView(established=True, grants=grants, as_of=got.as_of, by_id={g.grant_id: g for g in grants}, **base)


def tree_changes(first: GrantView, second: GrantView) -> tuple[list[str], list[str], list[str]]:
    """What differs between two readings of the task's grants: (ids only in the second, ids only
    in the first, ids in both whose record differs: a revocation, or any other change)."""
    def bodies(view: GrantView) -> dict[str, bytes]:
        return {gid: aa.canonical_json(g, allow_fractional=True) for gid, g in view.by_id.items()}
    a, b = bodies(first), bodies(second)
    return (sorted(set(b) - set(a)), sorted(set(a) - set(b)), sorted(g for g in set(a) & set(b) if a[g] != b[g]))


def tree_findings(view: GrantView, requester: aa.Principal) -> list[tuple[str, str]]:
    """What the shape of the grant tree itself shows (AA-026). Self-delegation is information:
    the authorization server enforced the narrowing, so writes under such a grant are judged
    against the chain up to the root like any other. Everything else here means the authority
    cannot be traced back to the requester."""
    out: list[tuple[str, str]] = []
    for g in view.grants:
        parent_id = g.parent_grant_id
        if g.delegator.principal_id == g.delegate.principal_id:
            out.append((rc.AZ_GRANT_SELF_DELEGATION,
                        f"grant {g.grant_id} was delegated by {g.delegate.principal_id} to itself"
                        + (f" under parent {parent_id}" if type(parent_id) is str else "")))
        if type(parent_id) is not str:
            if g.delegator.principal_id != requester.principal_id:
                out.append((rc.AZ_GRANT_ROOT_NOT_FROM_REQUESTER,
                            f"root grant {g.grant_id} was issued by {g.delegator.principal_id}, not by the "
                            f"requester {requester.principal_id}"))
            continue
        parent = view.by_id.get(parent_id)
        if parent is None:
            out.append((rc.AZ_PARENT_GRANT_MISSING, f"grant {g.grant_id} names parent {parent_id}, which the "
                                                    f"authorization server did not return for this task"))
        elif g.delegator.principal_id != parent.delegate.principal_id:
            out.append((rc.AZ_GRANT_DELEGATOR_NOT_PARENT_DELEGATE,
                        f"grant {g.grant_id} was delegated by {g.delegator.principal_id}; its parent "
                        f"{parent_id} is held by {parent.delegate.principal_id}"))
        chain, stopped = view.chain(g.grant_id)
        top = chain[-1] if chain else None
        rooted = stopped is None and top is not None and top.delegator.principal_id == requester.principal_id
        if not rooted:
            why = "its chain of parents loops" if stopped == "cycle" else \
                "its chain of parents does not end in a root grant issued by the requester"
            out.append((rc.AZ_GRANT_NOT_DESCENDED_FROM_REQUESTER_ROOT, f"grant {g.grant_id}: {why}"))
    return out


def read_approvals(task_id: str, source_id: str, collector: Collector) -> tuple[dict[str, dt.datetime] | None, str]:
    """grant_id -> earliest recorded approval time, from the authorization server's audit events.
    (None, why) if that read is not whole."""
    def check(records: list[dict]) -> str | None:
        for i, rec in enumerate(records):
            if rec.get("event") == APPROVAL_EVENT:
                try:
                    aa.parse_ts(rec.get("at"))
                except aa.ContractError:
                    return f"approval event {i + 1} has no usable time"
                if type(rec.get("grant_id")) is not str:
                    return f"approval event {i + 1} names no grant"
        return None
    got = collector.fetch(source_id, {"collection": GRANT_EVENTS_COLLECTION, "task_id": task_id}, check=check)
    if not got.ok:
        return None, f"{got.failure}: {got.item.retrieval.error}"
    out: dict[str, dt.datetime] = {}
    for rec in got.item.records:
        if rec.get("event") == APPROVAL_EVENT:
            at = aa.parse_ts(rec["at"])
            if rec["grant_id"] not in out or at < out[rec["grant_id"]]:
                out[rec["grant_id"]] = at
    return out, ""


def read_redemptions(task_id: str, source_id: str | None, collector: Collector
                     ) -> tuple[list[tuple[str, str]] | None, str, str | None]:
    """(actor principal id, grant id) of every redemption the authorization server recorded for
    the task (`token_issued` audit events), read anew; (None, why, evidence id) if that read is
    not whole. AA-046: a record the worker does not control of the worker having taken part."""
    if source_id is None:
        return None, "no grant source is configured on the verifier", None
    got = collector.fetch(source_id, {"collection": GRANT_EVENTS_COLLECTION, "task_id": task_id}, fresh=True)
    if not got.ok:
        return None, f"{got.failure}: {got.item.retrieval.error}", got.evidence_id
    out = [(rec["actor"], rec["grant_id"]) for rec in got.item.records
           if rec.get("event") == REDEMPTION_EVENT and rec.get("task_id") == task_id
           and type(rec.get("actor")) is str and type(rec.get("grant_id")) is str]
    return out, "", got.evidence_id


#: the authorization server's audit events for a call the enforcement point reported (AA-058)
CALL_COUNTED_EVENT = "call_counted"
CALL_REFUSED_EVENT = "call_refused"
_TIMED_EVENTS = (REDEMPTION_EVENT, CALL_COUNTED_EVENT, CALL_REFUSED_EVENT)


def read_call_events(task_id: str, source_id: str | None, collector: Collector
                     ) -> tuple[list[dict] | None, str, str | None]:
    """The task's redemption and call events (`token_issued`, `call_counted`, `call_refused`) as
    the authorization server recorded them, read by task id after every decision read (AA-058).
    (None, why, evidence id) if the read is not whole or an event of those kinds has no usable time
    or names no grant."""
    if source_id is None:
        return None, "no grant source is configured on the verifier", None

    def check(records: list[dict]) -> str | None:
        for i, rec in enumerate(records):
            if rec.get("event") in _TIMED_EVENTS:
                try:
                    aa.parse_ts(rec.get("at"))
                except aa.ContractError:
                    return f"{rec.get('event')} event {i + 1} has no usable time"
                if type(rec.get("grant_id")) is not str:
                    return f"{rec.get('event')} event {i + 1} names no grant"
        return None
    # the same read as `read_redemptions`, which the engine makes just before, after every decision
    # read: reused from the collector rather than asked again; the shape rule is applied here
    got = collector.fetch(source_id, {"collection": GRANT_EVENTS_COLLECTION, "task_id": task_id})
    if not got.ok:
        return None, f"{got.failure}: {got.item.retrieval.error}", got.evidence_id
    problem = check(list(got.item.records))
    if problem is not None:
        return None, f"malformed: {problem}", got.evidence_id
    return [dict(r) for r in got.item.records if r.get("event") in _TIMED_EVENTS and r.get("task_id") == task_id], \
        "", got.evidence_id
