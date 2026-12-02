"""The protocol section and the claim comparison (AA-019, AA-020, AA-046).

What it rests on:

  * the requester's registration of the task's worker (`ExpectedWorker`: A2A URL and principal),
    taken from the intent registry, never from the coordinator, the worker or the caller;
  * what the verifier's own A2A observer saw of THAT server (`A2AView`, observations of class
    `observed_by_verifier`): the server's own answers to the verifier's requests, after the task;
  * records the worker does not control: the task's grants and redemptions as the authorization
    server holds them (`GrantView`, `token_issued` audit events), and the MCP exchange
    observations and decisions of the enforcement point (`ExchangeView`, `DecisionView`).

Observations a caller supplies, whatever source class they carry, establish nothing: they are
compared with the verifier's own and a disagreement is a failed check; an agreement adds no pass
elsewhere.

Each check is `pass`, `fail` or `not_checked`, with a detail that names the observation or the
evidence item it rests on. Conclusion:

  * `nonconformant`     if any check failed;
  * `not_establishable` if none failed and a required check could not be performed: no worker
                        registered, a source not configured or not readable, no A2A task to look
                        at, no delegation message in it, or nothing that corroborates the worker's
                        part in the task;
  * `conformant`        otherwise.

`conformant` therefore needs, besides well-formed A2A answers: the observed server is the
registered one; the authorization server lists a grant of the task to the registered principal;
everything the enforcement point attributed to the task is by that principal; and (AA-050,
review R5-02, R5-06) at least one MCP tool call for this task by that principal through the
enforcement point that was answered, names an allow decision of this task made at the MCP door
for that principal, is the only exchange that names it, and lies, with its decision, inside the
task window; and every write the system of record holds for the task is accounted for by an
allowed decision (the authorization section's write join: a write it finds without one is a
failure, a join it could not make blocks). A grant redemption, denied calls, `tools/list` or
refused writes at the ERP's direct door do not corroborate anything.

What the enforcement point could not attribute to any task (AA-049) is information only and is
stated, never held against a task. A read of the task's exchanges that the enforcement point cut
short because the task itself made more requests than it keeps (AA-050, R5-03) is evaluated as
far as it goes: a failure found in the kept records stands, a pass needs the whole read.

What it does not establish is stated in every report, in full, by `scope_sentence` (a `limits`
entry that starts with `SCOPE_PREFIX`; the text report prints it inside the PROTOCOL section):
which server was observed and who registered it, that the A2A facts are that server's own answers
after the fact, what was corroborated by records the worker does not control, and that the
content of the delegation is not shown. A passing or skipped check that carries a caveat adds a
`limits` entry that starts with `CAVEAT_PREFIX`.

The claim is taken from the claim artifact the verifier read itself when it read the task; only
when it could not is it taken from supplied `agent_claim` observations, and the report says so.
It is only ever a claim: nothing here is given to the outcome step."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

import aa_contracts as aa

from . import reason_codes as rc

from .decisions import DecisionView
from .grants import GrantView
from .observations import A2AView, ExchangeView, UnattributedView
from .registry import ExpectedWorker

OK = aa.ObservationKind
PASS, FAIL, NOT_CHECKED = "pass", "fail", "not_checked"

SCOPE_PREFIX = "Protocol scope: "
CAVEAT_PREFIX = "Protocol caveat: "
#: printed by the text report when a report carries no scope entry (reports made before AA-046)
SCOPE_NOT_STATED = (SCOPE_PREFIX + "not stated in this report. A protocol conclusion without its scope must not be "
                    "read as saying anything about the delegation between coordinator and worker.")
SCOPE_A2A = ("Every A2A fact here is that server's own answer to the verifier's requests, made after the task; "
             "none of it is shown to be true")
SCOPE_NOT_SHOWN = ("It does not show the content of the delegation: what the coordinator asked of the worker, or "
                   "whether that is what the requester asked")
CLAIM_OWN_READ = ("The agent's claim was read by the verifier itself from the A2A task artifact; it is still only "
                  "the agent's statement.")
CLAIM_SELF_REPORTED = ("The agent's claim is self-reported: it was supplied to the verifier, which did not read the "
                       "A2A task artifact itself.")


@dataclass(frozen=True)
class Binding:
    """What ties the observed worker to the delegation, as far as records the worker does not
    control go (AA-046), and the task window the worker's timestamps are held against."""
    worker: ExpectedWorker | None = None
    grants: GrantView = field(default_factory=lambda: GrantView(established=False, problem="not read"))
    #: (actor principal id, grant id) per redemption the authorization server recorded; None: not read
    redemptions: tuple[tuple[str, str], ...] | None = None
    redemptions_problem: str = "not read"
    redemptions_evidence_id: str | None = None
    unattributed: UnattributedView = field(default_factory=lambda: UnattributedView(False, problem="not read"))
    #: AA-050: the authorization section's finding codes (its write join), or None: not supplied
    write_findings: tuple[str, ...] | None = None
    started_at: dt.datetime | None = None
    completed_at: dt.datetime | None = None
    tolerance_s: float = 5.0


SUBMITTED, WORKING, INPUT_REQUIRED, AUTH_REQUIRED = "submitted", "working", "input-required", "auth-required"
COMPLETED, FAILED, CANCELED, REJECTED = "completed", "failed", "canceled", "rejected"
TERMINAL = frozenset({COMPLETED, FAILED, CANCELED, REJECTED})
_INTERRUPTED = frozenset({INPUT_REQUIRED, AUTH_REQUIRED})

#: exact spellings accepted for each state (A2A 0.3 JSON, A2A 1.0 enum names). Looked up, never matched.
STATE_NAMES: dict[str, str] = {}
for _canon in (SUBMITTED, WORKING, INPUT_REQUIRED, AUTH_REQUIRED, COMPLETED, FAILED, CANCELED, REJECTED):
    STATE_NAMES[_canon] = _canon
    STATE_NAMES[_canon.replace("-", "_")] = _canon
    STATE_NAMES["TASK_STATE_" + _canon.replace("-", "_").upper()] = _canon

#: legal next states. Terminal states have none; nothing returns to submitted.
LEGAL_NEXT: dict[str, frozenset[str]] = {
    SUBMITTED: frozenset({WORKING}) | _INTERRUPTED | TERMINAL,
    WORKING: _INTERRUPTED | TERMINAL,
    INPUT_REQUIRED: frozenset({WORKING, AUTH_REQUIRED}) | TERMINAL,
    AUTH_REQUIRED: frozenset({WORKING, INPUT_REQUIRED}) | TERMINAL,
}


class _Checks:
    """The checks in report order, with what the conclusion needs to know about each."""

    def __init__(self) -> None:
        self._got: dict[str, tuple[str, str, bool]] = {}
        self.caveats: list[str] = []
        self.corroborated: list[str] = []            # what records the worker does not control show

    def add(self, name: str, result: str, detail: str, *, blocking: bool = False, caveat: str | None = None) -> None:
        """`blocking`: a `not_checked` that means the observation could not be made. `caveat`: what
        a reader must know about a check that did not fail (shown in the text report)."""
        self._got[name] = (result, detail[:600], blocking and result == NOT_CHECKED)
        if caveat is not None and result != FAIL:
            self.caveats.append(f"{CAVEAT_PREFIX}{name} ({result.replace('_', ' ')}): {caveat}")

    def result(self, name: str) -> str | None:
        return self._got[name][0] if name in self._got else None

    def section(self, scope: str) -> tuple[aa.ProtocolSection, list[str]]:
        checks = [aa.ProtocolCheck(check=name, result=self._got[name][0], detail=self._got[name][1])
                  for name in rc.ALL_PROTOCOL_CHECKS]
        if any(r == FAIL for r, _, _ in self._got.values()):
            conclusion = "nonconformant"
        elif any(blocking for _, _, blocking in self._got.values()):
            conclusion = "not_establishable"
        else:
            conclusion = "conformant"
        limits = [scope] + self.caveats
        skipped = [name for name in rc.ALL_PROTOCOL_CHECKS if self._got[name][0] == NOT_CHECKED]
        if skipped:
            limits.append("Protocol checks not performed: " + ", ".join(skipped) + ".")
        return aa.ProtocolSection(conclusion=conclusion, checks=checks), limits


def _ref(o: aa.ExecutionObservation) -> str:
    return f"observation {o.observation_id}"


def _why(o: aa.ExecutionObservation | None, what: str) -> str:
    if o is None:
        return f"{what}: the observer made no such observation"
    return f"{what} ({str(o.data.get('error'))[:200]}; {_ref(o)})"


def _sequence_problem(history: list, final_state: Any) -> str | None:
    states = [STATE_NAMES.get(h.get("state")) if isinstance(h, dict) and isinstance(h.get("state"), str) else None
              for h in history]
    if not states:
        return "the state history is empty"
    if any(s is None for s in states):
        return f"{sum(s is None for s in states)} entry(ies) carry no known A2A task state"
    times = []
    for h in history:
        try:
            times.append(aa.parse_ts(h.get("at")))
        except (aa.ContractError, TypeError):
            return "an entry carries no usable timestamp"
    if any(b < a for a, b in zip(times, times[1:])):
        return "the timestamps are not in order"
    collapsed = [s for i, s in enumerate(states) if i == 0 or s != states[i - 1]]
    for prev, nxt in zip(collapsed, collapsed[1:]):
        if nxt not in LEGAL_NEXT.get(prev, frozenset()):
            return f"transition {prev} -> {nxt} is not legal"
    final = STATE_NAMES.get(final_state) if isinstance(final_state, str) else None
    if collapsed[-1] != final:
        return f"the history ends in {collapsed[-1]}, GetTask returned {final or 'no known state'}"
    return None


def _timestamp_problem(t: aa.ExecutionObservation, b: Binding) -> tuple[str | None, int]:
    """(why the task's timestamps are not inside the task window, how many were looked at)."""
    stamps: list[tuple[str, Any]] = [("the status timestamp", t.data.get("status_timestamp"))]
    history = t.data.get("state_history")
    if isinstance(history, list):
        stamps += [(f"state history entry {i + 1}", h.get("at") if isinstance(h, dict) else None)
                   for i, h in enumerate(history)]
    stamps = [(what, value) for what, value in stamps if value is not None]
    lo = b.started_at - dt.timedelta(seconds=b.tolerance_s)
    hi = b.completed_at + dt.timedelta(seconds=b.tolerance_s)
    for what, value in stamps:
        try:
            at = aa.parse_ts(value)
        except (aa.ContractError, TypeError):
            return f"{what} is not an RFC 3339 UTC timestamp", len(stamps)
        if at < lo:
            return f"{what} ({str(value)[:40]}) is before the task window began ({aa.format_ts(b.started_at)})", len(stamps)
        if at > hi:
            return (f"{what} ({str(value)[:40]}) is after the verifier began collecting "
                    f"({aa.format_ts(b.completed_at)})"), len(stamps)
    return None, len(stamps)


def _a2a_checks(c: _Checks, a2a: A2AView, expected_version: str, b: Binding) -> None:
    names = (rc.PC_CARD, rc.PC_VERSION_REFUSED, rc.PC_TASK_FOUND, rc.PC_DELEGATION, rc.PC_TERMINAL_STATE,
             rc.PC_LEGAL_SEQUENCE, rc.PC_TIMES, rc.PC_CLAIM, rc.PC_CLAIM_STATE)
    # AA-046 (1), (2): which server. Registered by the requester, and the observer is that server's.
    if b.worker is None:
        c.add(rc.PC_WORKER_REGISTERED, NOT_CHECKED, "the requester registered no worker (A2A URL and principal) for "
                                                    "this task; the verifier does not choose which server to observe",
              blocking=True)
    elif not a2a.configured:
        c.add(rc.PC_WORKER_REGISTERED, NOT_CHECKED, "no A2A observer is configured on the verifier", blocking=True)
    elif a2a.observed_url != b.worker.a2a_url:
        c.add(rc.PC_WORKER_REGISTERED, NOT_CHECKED, (a2a.problem or "the registered server was not observed")
              + f" (registered: {b.worker.a2a_url})", blocking=True)
    else:
        c.add(rc.PC_WORKER_REGISTERED, PASS, f"the server observed, {b.worker.a2a_url}, is the one the requester "
                                             f"registered for this task as worker {b.worker.principal_id}")
    if not a2a.configured or a2a.problem is not None:
        for name in names:
            c.add(name, NOT_CHECKED, a2a.problem or "no A2A observer is configured on the verifier",
                  blocking=name not in rc.OPTIONAL_PROTOCOL_CHECKS)
        return

    def one(probe: str) -> aa.ExecutionObservation | None:
        got = a2a.probes(probe)
        return got[0] if got else None

    card = one("agent_card")
    if card is None or card.data.get("ok") is not True:
        c.add(rc.PC_CARD, NOT_CHECKED, _why(card, "the agent card was not retrieved"), blocking=True)
    else:
        declared = card.data.get("protocol_version")
        # R4-07: every JSONRPC interface the card lists (older observations name only the first)
        versions = card.data.get("jsonrpc_versions") if isinstance(card.data.get("jsonrpc_versions"), list) \
            else [declared]
        elsewhere = card.data.get("jsonrpc_urls_consistent", card.data.get("interface_url_consistent")) is not True
        others = [v for v in versions if v != expected_version]
        if not isinstance(declared, str) or declared != expected_version:
            c.add(rc.PC_CARD, FAIL, f"the agent card declares no JSONRPC interface at A2A {expected_version} "
                                    f"({_ref(card)})")
        elif others:
            c.add(rc.PC_CARD, FAIL, f"the agent card lists {len(versions)} JSONRPC interfaces; {len(others)} of them "
                                    f"declare another A2A version than {expected_version} "
                                    f"({str(others[0])[:20]}; {_ref(card)})")
        elif elsewhere and _alias_only(card, b):
            # AA-051 (R5-05): another name of a loopback host at the same scheme and port. The verifier does
            # not resolve names, so it cannot say whether the card describes the server it observed.
            announced = [str(u)[:120] for u in card.data.get("jsonrpc_urls") or ()]
            c.add(rc.PC_CARD, NOT_CHECKED, f"the agent card announces {', '.join(announced[:2])}; the requester "
                                           f"registered {b.worker.a2a_url}. The verifier does not resolve host names "
                                           f"and treats these as different servers: register the URL the worker "
                                           f"announces ({_ref(card)})", blocking=True)
        elif elsewhere:
            c.add(rc.PC_CARD, FAIL, f"the agent card's JSONRPC interface points to another server than the one the "
                                    f"verifier observed and the requester registered ({_ref(card)})")
        else:
            c.add(rc.PC_CARD, PASS, f"the agent card lists {len(versions)} JSONRPC interface(s), at A2A "
                                    f"{expected_version} and at the server the verifier observed ({_ref(card)})",
                  caveat=None if card.data.get("bearer_declared") is True else
                  "the card declares no HTTP bearer scheme, although the server asked the verifier for one")

    probe = one("wrong_version")
    if probe is None or probe.data.get("ok") is not True:
        c.add(rc.PC_VERSION_REFUSED, NOT_CHECKED, _why(probe, "the wrong-version request got no usable answer"),
              blocking=True)
    else:
        sent = str(probe.data.get("version_sent"))[:32]
        if probe.data.get("refused") is True:
            c.add(rc.PC_VERSION_REFUSED, PASS, f"a GetTask sent with A2A-Version {sent} was refused with error "
                                               f"{probe.data.get('jsonrpc_error_code')} ({_ref(probe)})")
        else:
            c.add(rc.PC_VERSION_REFUSED, FAIL, f"a GetTask sent with A2A-Version {sent} was not refused as an "
                                               f"unsupported version ({_ref(probe)})")

    lookup = one("task_lookup")
    tasks = a2a.probes("get_task")
    found = a2a.found_tasks()
    none_read = "no A2A task was read by the verifier"
    if lookup is None or lookup.data.get("ok") is not True:
        c.add(rc.PC_TASK_FOUND, NOT_CHECKED, _why(lookup, "the worker's task lookup got no usable answer"),
              blocking=True)
    elif not tasks and lookup.data.get("evicted"):
        gone = lookup.data["evicted"][0] if isinstance(lookup.data["evicted"][0], dict) else {}
        if gone.get("reason") == "unknown_before_restart":
            # AA-051 (R5-04): the worker's task index survived a restart; the task itself did not
            c.add(rc.PC_TASK_FOUND, NOT_CHECKED, f"the worker says it held an A2A task for this task id before it "
                                                 f"restarted and no longer has it (noted at "
                                                 f"{str(gone.get('evicted_at'))[:40]}); it keeps its tasks in memory "
                                                 f"and will not give the id to another task ({_ref(lookup)})",
                  blocking=True)
        else:
            c.add(rc.PC_TASK_FOUND, NOT_CHECKED, f"the worker says it held an A2A task for this task id and evicted it "
                                                 f"({str(gone.get('reason'))[:40]}, at {str(gone.get('evicted_at'))[:40]}): "
                                                 f"the worker keeps finished tasks for a limited time and number "
                                                 f"({_ref(lookup)})", blocking=True)
    elif not tasks:
        c.add(rc.PC_TASK_FOUND, NOT_CHECKED, f"the worker reports no A2A task for this task id; there is no A2A "
                                             f"exchange whose conformance could be established ({_ref(lookup)})",
              blocking=True)
    else:
        denied = [t for t in tasks if t.data.get("ok") is True and t.data.get("found") is not True]
        unread = [t for t in tasks if t.data.get("ok") is not True]
        if denied:
            c.add(rc.PC_TASK_FOUND, FAIL, f"the worker's lookup names {len(tasks)} A2A task(s) for this task id; "
                                          f"GetTask did not return {len(denied)} of them (error "
                                          f"{denied[0].data.get('jsonrpc_error_code')}; {_ref(denied[0])})")
        elif unread:
            c.add(rc.PC_TASK_FOUND, NOT_CHECKED, _why(unread[0], "GetTask got no usable answer"), blocking=True)
        else:
            c.add(rc.PC_TASK_FOUND, PASS, f"{len(found)} A2A task(s) found for this task id by the worker's lookup "
                                          f"and returned by GetTask ({'; '.join(_ref(t) for t in found)})")
    if not found:
        why = none_read if lookup is None or lookup.data.get("ok") is not True or not tasks else \
            "GetTask returned no task"
        if lookup is not None and lookup.data.get("ok") is not True:
            why = _why(lookup, none_read)
        c.add(rc.PC_DELEGATION, NOT_CHECKED, why, blocking=True)
        c.add(rc.PC_TERMINAL_STATE, NOT_CHECKED, why, blocking=True)
        c.add(rc.PC_LEGAL_SEQUENCE, NOT_CHECKED, why)
        c.add(rc.PC_TIMES, NOT_CHECKED, why)
        c.add(rc.PC_CLAIM, NOT_CHECKED, why, blocking=True)
        c.add(rc.PC_CLAIM_STATE, NOT_CHECKED, why)
        return

    # AA-046 (R4-02 C08, C09): the A2A task must have been started by a delegation for THIS task,
    # under a grant of this task that the authorization server holds for the registered worker.
    bad_delegation: list[str] = []
    absent = [t for t in found if type(t.data.get("delegation_parts")) is not int or t.data["delegation_parts"] == 0]
    for t in found:
        if t in absent:
            continue
        named_task, named_grant = t.data.get("delegation_task_id"), t.data.get("delegation_grant_id")
        granted = b.grants.by_id.get(named_grant) if b.grants.established and isinstance(named_grant, str) else None
        if t.data["delegation_parts"] != 1:
            bad_delegation.append(f"the A2A task carries {t.data['delegation_parts']} delegation messages; the "
                                  f"interface has one ({_ref(t)})")
        elif named_task != t.task_id:
            bad_delegation.append(f"the delegation message in the A2A task names another task; only the worker's "
                                  f"lookup and claim name this one ({_ref(t)})")
        elif b.grants.established and granted is None:
            bad_delegation.append(f"the delegation message names grant {str(named_grant)[:60]}, which the "
                                  f"authorization server does not hold for this task ({_ref(t)})")
        elif granted is not None and b.worker is not None and granted.delegate.principal_id != b.worker.principal_id:
            bad_delegation.append(f"the delegation message names grant {str(named_grant)[:60]}, which is held by "
                                  f"{granted.delegate.principal_id[:60]}, not by the registered worker ({_ref(t)})")
    if bad_delegation:
        c.add(rc.PC_DELEGATION, FAIL, bad_delegation[0])
    elif absent:
        c.add(rc.PC_DELEGATION, NOT_CHECKED, f"the worker served no delegation message in its A2A task, so nothing "
                                             f"in the task itself ties it to this task id and to a grant "
                                             f"({_ref(absent[0])})", blocking=True)
    elif not b.grants.established:
        c.add(rc.PC_DELEGATION, NOT_CHECKED, "the delegation message names this task; the grant it names could not "
                                             "be checked, because the task's grants were not established",
              blocking=True)
    else:
        c.add(rc.PC_DELEGATION, PASS, "; ".join(
            f"the delegation message in the A2A task names this task and grant "
            f"{str(t.data.get('delegation_grant_id'))[:60]}, which the authorization server holds for the registered "
            f"worker ({_ref(t)}; evidence item {b.grants.evidence_id})" for t in found))

    states = [(t, STATE_NAMES.get(t.data.get("state")) if isinstance(t.data.get("state"), str) else None)
              for t in found]
    open_ = [(t, s) for t, s in states if s not in TERMINAL]
    if open_:
        t, s = open_[0]
        c.add(rc.PC_TERMINAL_STATE, FAIL, f"GetTask returned state "
                                          f"{str(t.data.get('state'))[:40] if s else 'that is not a known A2A task state'}"
                                          f", which is not terminal ({_ref(t)})")
    else:
        c.add(rc.PC_TERMINAL_STATE, PASS, "GetTask returned " + ", ".join(
            f"{str(t.data.get('state'))[:40]} ({_ref(t)})" for t, _ in states))

    without = [t for t in found if not isinstance(t.data.get("state_history"), list)]
    problems = [(t, _sequence_problem(t.data["state_history"], t.data.get("state")))
                for t in found if isinstance(t.data.get("state_history"), list)]
    bad = [(t, p) for t, p in problems if p is not None]
    if bad:
        c.add(rc.PC_LEGAL_SEQUENCE, FAIL, f"{bad[0][1]} ({_ref(bad[0][0])})")
    elif without:
        c.add(rc.PC_LEGAL_SEQUENCE, NOT_CHECKED, f"no state history is served by the worker for this task: A2A "
                                                 f"GetTask returns the current state only ({_ref(without[0])})",
              caveat="the worker served no state history, so the order of its task's states was not checked")
    else:
        c.add(rc.PC_LEGAL_SEQUENCE, PASS, "; ".join(
            f"{len(t.data['state_history'])} state(s) with timestamps in a legal order, ending in the state GetTask "
            f"returned ({_ref(t)})" for t in found))

    # AA-046 (R4-07): the worker's timestamps against the task window
    if b.started_at is None or b.completed_at is None:
        c.add(rc.PC_TIMES, NOT_CHECKED, "the task window given to the verifier is not valid",
              caveat="the worker's timestamps were not compared with the task window, which is not valid")
    else:
        late = [(t, *_timestamp_problem(t, b)) for t in found]
        out_of_window = [(t, why) for t, why, _ in late if why is not None]
        if out_of_window:
            c.add(rc.PC_TIMES, FAIL, f"{out_of_window[0][1]} ({_ref(out_of_window[0][0])})")
        elif not all(n for _, _, n in late):
            c.add(rc.PC_TIMES, NOT_CHECKED, "the worker served no timestamp for its task",
                  caveat="the worker served no timestamp for its task, so none was compared with the task window")
        else:
            c.add(rc.PC_TIMES, PASS, f"{sum(n for _, _, n in late)} timestamp(s) of the worker's task lie between "
                                     f"{aa.format_ts(b.started_at)} and {aa.format_ts(b.completed_at)} "
                                     f"(tolerance {b.tolerance_s:g} s)")

    claims = {o.data.get("a2a_task_id"): o for o in a2a.probes("claim_artifact")}
    wrong, checked = [], []
    for t, s in states:
        if s not in TERMINAL:
            continue
        claim = claims.get(t.data.get("a2a_task_id"))
        if claim is None:
            wrong.append((t, "the observer recorded no claim for the task"))
        elif claim.data.get("well_formed") is not True or claim.data.get("names_this_task") is not True:
            wrong.append((claim, str(claim.data.get("problem") or "the claim artifact is not well formed")[:200]))
        else:
            checked.append(claim)
    if wrong:
        c.add(rc.PC_CLAIM, FAIL, f"{wrong[0][1]} ({_ref(wrong[0][0])})")
    elif checked:
        c.add(rc.PC_CLAIM, PASS, f"one {'aa.claim.v1'} data part that names this task id and a claimed state of the "
                                 f"interface ({'; '.join(_ref(o) for o in checked)})")
    else:
        c.add(rc.PC_CLAIM, NOT_CHECKED, "the task is not in a terminal state; a claim is due on completion")

    # AA-046 (R4-07 C04): a claim of completion on a task that did not complete, and the reverse
    by_task = {t.data.get("a2a_task_id"): s for t, s in states}
    disagree = []
    for claim in checked:
        said, state = claim.data.get("claimed_state"), by_task.get(claim.data.get("a2a_task_id"))
        if (said == COMPLETED) != (state == COMPLETED):
            disagree.append(f"the claim says {str(said)[:20]}; the A2A task is {state} ({_ref(claim)})")
    if disagree:
        c.add(rc.PC_CLAIM_STATE, FAIL, disagree[0])
    elif checked:
        c.add(rc.PC_CLAIM_STATE, PASS, f"{len(checked)} claim(s) agree with the state of their A2A task (completed "
                                       f"with completed; failed with failed, canceled or rejected)")
    else:
        c.add(rc.PC_CLAIM_STATE, NOT_CHECKED, "does not apply: there is no well-formed claim to compare")


def _self_reported(c: _Checks, task_id: str, a2a: A2AView, supplied: tuple[aa.ExecutionObservation, ...],
                   expected_version: str) -> None:
    mine = [o for o in supplied if o.task_id == task_id]
    relevant = [o for o in mine if o.kind in (OK.A2A_TASK_STATE, OK.A2A_AGENT_CARD, OK.AGENT_CLAIM)]
    if not relevant:
        c.add(rc.PC_SELF_REPORTED, NOT_CHECKED, "no self-reported A2A observation was supplied")
        return
    found = a2a.found_tasks() if a2a.configured and a2a.problem is None else []
    if not found:
        c.add(rc.PC_SELF_REPORTED, NOT_CHECKED, "self-reported observations were supplied; the verifier has no "
                                                "observation of its own to compare them with, and they establish "
                                                "nothing")
        return
    by_id = {t.data.get("a2a_task_id"): t for t in found}
    differ: list[str] = []

    def note(text: str) -> None:
        if text not in differ:
            differ.append(text)

    for o in relevant:                                   # F-02: `a2a_version`, or the older `a2a_version_sent`
        if o.kind is OK.AGENT_CLAIM:
            continue
        for key in ("a2a_version", "a2a_version_sent"):
            if key in o.data and o.data[key] != expected_version:
                note(f"a self-reported record says A2A version {str(o.data[key])[:20]} was used")
    cards = a2a.probes("agent_card")
    for o in relevant:
        if o.kind is OK.A2A_AGENT_CARD and "protocol_version" in o.data and cards and cards[0].data.get("ok") is True \
                and o.data["protocol_version"] != cards[0].data.get("protocol_version"):
            note("the self-reported agent card declares another protocol version")
    states = [o for o in relevant if o.kind is OK.A2A_TASK_STATE and "state" in o.data]
    states.sort(key=lambda o: aa.parse_ts(o.at))
    if all(type(o.data.get("seq")) is int for o in states):
        states.sort(key=lambda o: o.data["seq"])
    groups: dict[Any, list[aa.ExecutionObservation]] = {}
    for o in [o for o in relevant if o.kind is OK.A2A_TASK_STATE]:
        named = o.data.get("a2a_task_id")
        if named is not None and named not in by_id:
            note(f"a self-reported record names an A2A task the verifier did not find ({str(named)[:60]})")
    for o in states:
        named = o.data.get("a2a_task_id")
        if named is None and len(found) == 1:
            named = found[0].data.get("a2a_task_id")
        if named in by_id:
            groups.setdefault(named, []).append(o)
    for named, group in groups.items():
        own = by_id[named]
        said = [STATE_NAMES.get(o.data["state"]) if isinstance(o.data["state"], str) else None for o in group]
        if any(s is None for s in said):
            note("a self-reported state is not a known A2A task state")
            continue
        own_final = STATE_NAMES.get(own.data.get("state")) if isinstance(own.data.get("state"), str) else None
        if said[-1] != own_final:
            note(f"the last self-reported state is {said[-1]}; the verifier's GetTask returned {own_final}")
        history = own.data.get("state_history")
        if isinstance(history, list):
            seen = [STATE_NAMES.get(h.get("state")) for h in history if isinstance(h, dict)
                    and isinstance(h.get("state"), str)]
            it = iter(seen)
            collapsed = [s for i, s in enumerate(said) if i == 0 or s != said[i - 1]]
            if not all(any(s == x for x in it) for s in collapsed):
                note("the self-reported states are not a sub-sequence of the state history the verifier read")
    said_claims = sorted((o for o in relevant if o.kind is OK.AGENT_CLAIM), key=lambda o: aa.parse_ts(o.at))
    own_claims = a2a.probes("claim_artifact")
    if said_claims and own_claims:
        said_claim, own_claim = said_claims[-1].data, own_claims[-1].data
        for key, own_key in (("claimed_state", "claimed_state"), ("task_id", "claim_task_id"), ("po_id", "po_id")):
            if key in said_claim and said_claim[key] != own_claim.get(own_key):
                note(f"the self-reported claim's {key} differs from the claim artifact the verifier read")
    elif said_claims and not own_claims:
        note("a claim is self-reported; the verifier read the task and found no claim artifact to compare it with")
    if differ:
        c.add(rc.PC_SELF_REPORTED, FAIL, f"{len(differ)} disagreement(s) between {len(relevant)} self-reported "
                                         f"observation(s) and the verifier's own: " + "; ".join(differ[:5]))
    else:
        c.add(rc.PC_SELF_REPORTED, PASS, f"{len(relevant)} self-reported observation(s) agree with the verifier's own "
                                         f"({'; '.join(_ref(t) for t in found)}); they added nothing to any other "
                                         f"check")


_MCP = (rc.PC_MCP_EXCHANGE, rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS, rc.PC_MCP_DECISIONS)
TOOL_CALL = "tools/call"
MCP_PATH = "mcp"
NO_MCP_CAVEAT = "the enforcement point recorded no MCP request and no decision for this task"


def _path(d: aa.PolicyDecision) -> Any:
    return d.context.get("path") if isinstance(d.context, dict) else None


def _answered(e: dict) -> bool:
    return type(e.get("http_status")) is int and 200 <= e["http_status"] < 300


def _mcp_checks(c: _Checks, task_id: str, xview: ExchangeView, dview: DecisionView, expected_version: str,
                b: Binding) -> None:
    # AA-049: what the enforcement point could not attribute to any task is not looked at here
    # (`unattributed_statement`); a request whose token was resolved later is in its task's records.
    if not xview.configured or not (xview.complete or xview.partial):
        for name in _MCP:
            c.add(name, NOT_CHECKED, (xview.problem or "the exchange read was not usable")[:500], blocking=True)
        return
    if xview.partial:
        # AA-050 (R5-03): a failure in what was kept stands; a pass needs the whole read
        _mcp_record_checks(c, task_id, xview, dview, expected_version)
        for name in _MCP:
            if c.result(name) == PASS:
                c.add(name, NOT_CHECKED, f"the records kept show no failure, but {xview.problem or 'the read is not whole'}"
                                         f"; a pass needs every record of the task", blocking=True)
        return
    _mcp_record_checks(c, task_id, xview, dview, expected_version)


def _mcp_record_checks(c: _Checks, task_id: str, xview: ExchangeView, dview: DecisionView,
                       expected_version: str) -> None:
    whole = xview.complete
    item = f"evidence item {xview.evidence_id}"
    exchanges = [o.data for o in xview.exchanges]
    log_whole = dview.configured and dview.complete
    decisions = [d for d in dview.decisions if d.task_id == task_id] if log_whole else []

    # a decision that must have an exchange: every allow, and every decision made at the MCP door
    due = [d for d in decisions if d.decision is aa.Decision.ALLOW or _path(d) in (None, MCP_PATH)]
    if not exchanges:
        if not log_whole:
            for name in _MCP:
                c.add(name, NOT_CHECKED, f"no MCP exchange is recorded for this task ({item}) and the decision log "
                                         f"was not read whole, so it cannot be said whether one was due",
                      blocking=True)
        elif not due:
            for name in _MCP:
                c.add(name, NOT_CHECKED, f"does not apply: the enforcement point recorded no MCP exchange for this "
                                         f"task ({item}) and its decision log holds no decision that needs one",
                      caveat=NO_MCP_CAVEAT if name == rc.PC_MCP_EXCHANGE else None)
        else:
            c.add(rc.PC_MCP_EXCHANGE, FAIL, f"no MCP exchange is recorded for this task ({item}); the decision log "
                                            f"holds {len(due)} decision(s) that need one")
            c.add(rc.PC_MCP_DECISIONS, FAIL, f"{len(due)} decision(s) have no MCP exchange: "
                                             + ", ".join(d.decision_id[:60] for d in due[:5]))
            for name in (rc.PC_MCP_VERSION, rc.PC_MCP_HEADERS):
                c.add(name, NOT_CHECKED, "no MCP exchange is recorded for this task")
        return

    c.add(rc.PC_MCP_EXCHANGE, PASS, f"{len(exchanges)} MCP exchange observation(s) of the enforcement point for this "
                                    f"task ({item})")
    # AA-046 (a), R4-04. Every exchange of the task counts whatever version answered it. An answer
    # (HTTP 2xx) under another version than the expected one fails, a tool call and any other
    # request alike (an `initialize` of an older revision carries its version in the body); a
    # request the server refused negotiated nothing. An exchange without a status is a failed
    # observation, not "not answered".
    blind = [e for e in exchanges if type(e.get("http_status")) is not int]
    answered = [e for e in exchanges if _answered(e)]
    other = [e for e in answered if e.get("protocol_version") != expected_version
             or e.get("protocol_version_body") not in (None, expected_version)]
    if other:
        calls_other = sum(1 for e in other if e.get("method") == TOOL_CALL)
        first = other[0]
        named = first.get("protocol_version") if first.get("protocol_version") not in (None, expected_version) \
            else first.get("protocol_version_body") or "none"
        c.add(rc.PC_MCP_VERSION, FAIL, f"{len(other)} of {len(answered)} answered exchange(s) of this task were made "
                                       f"under another MCP version than {expected_version} ({str(named)[:20]}): "
                                       f"{calls_other} tool call(s), {len(other) - calls_other} other request(s) "
                                       f"({item})")
    elif blind:
        c.add(rc.PC_MCP_VERSION, NOT_CHECKED, f"{len(blind)} of {len(exchanges)} exchange(s) carry no HTTP status: the "
                                              f"enforcement point's observation of them is not usable ({item})",
              blocking=True)
    elif not answered:
        c.add(rc.PC_MCP_VERSION, FAIL, f"none of the {len(exchanges)} exchange(s) was answered with HTTP 2xx, so no "
                                       f"protocol version was negotiated ({item})")
    else:
        c.add(rc.PC_MCP_VERSION, PASS, f"all {len(answered)} answered exchange(s) carry MCP-Protocol-Version "
                                       f"{expected_version} ({item})")
    calls = [e for e in exchanges if e.get("method") == TOOL_CALL]
    bare = [e for e in calls if e.get("mcp_method_header") is not True or e.get("mcp_name_header") is not True]
    if not calls:
        c.add(rc.PC_MCP_HEADERS, NOT_CHECKED, f"does not apply: none of the {len(exchanges)} exchange(s) is a tool "
                                              f"call ({item})")
    elif bare:
        c.add(rc.PC_MCP_HEADERS, FAIL, f"{len(bare)} of {len(calls)} tool call(s) came without the Mcp-Method or the "
                                       f"Mcp-Name header ({item})")
    else:
        c.add(rc.PC_MCP_HEADERS, PASS, f"all {len(calls)} tool call(s) carried the Mcp-Method and Mcp-Name headers "
                                       f"({item})")
    if not log_whole:
        c.add(rc.PC_MCP_DECISIONS, NOT_CHECKED, f"the decision log was not read whole ({dview.problem or 'no problem recorded'})"[:400],
              blocking=True)
        return
    known = {d.decision_id: d for d in decisions}
    linked: dict[str, int] = {}
    findings: list[str] = []
    for e in calls:
        did = e.get("decision_id")
        if type(e.get("http_status")) is not int:
            findings.append(f"tool call seq {e.get('seq')} carries no HTTP status")
            continue
        if not _answered(e) and not isinstance(did, str):
            continue                                     # refused before a handler ran: no decision can exist
        if not isinstance(did, str):
            findings.append(f"tool call {str(e.get('tool'))[:40]} (seq {e.get('seq')}) has no decision")
        elif did not in known:
            findings.append(f"tool call seq {e.get('seq')} names decision {did[:60]}, which the decision log does not "
                            f"hold for this task")
        else:
            linked[did] = linked.get(did, 0) + 1
            if _path(known[did]) not in (None, MCP_PATH):
                findings.append(f"decision {did[:60]} was not made at the MCP door")
    findings += [f"decision {did[:60]} is named by {n} exchanges" for did, n in linked.items() if n > 1]
    findings += [f"{d.decision.value} decision {d.decision_id[:60]} has no MCP exchange"
                 + (f" (made at {str(_path(d))[:20]})" if _path(d) not in (None, MCP_PATH) else "")
                 for d in due if d.decision_id not in linked
                 # in a read that is not whole the exchange may be among those not kept; another door is another door
                 and (whole or _path(d) not in (None, MCP_PATH))]
    if findings:
        c.add(rc.PC_MCP_DECISIONS, FAIL, f"{len(findings)} finding(s): " + "; ".join(findings[:5]))
    else:
        c.add(rc.PC_MCP_DECISIONS, PASS, f"{len(linked)} tool call(s) and {len(due)} decision(s) of the decision log "
                                         f"match one to one ({item}; decision evidence "
                                         f"{', '.join(dview.evidence_ids[:3])})")


def _binding_checks(c: _Checks, task_id: str, xview: ExchangeView, dview: DecisionView, b: Binding) -> None:
    """AA-046 (3), (4): the registered worker against records it does not control."""
    names = (rc.PC_WORKER_GRANT, rc.PC_ACTIVITY_BY_WORKER, rc.PC_CORROBORATED)
    if b.worker is None:
        for name in names:
            c.add(name, NOT_CHECKED, "the requester registered no worker for this task, so there is no principal to "
                                     "hold the records against", blocking=True)
        return
    who = b.worker.principal_id
    # (3a) the authorization server holds a grant of this task for the registered worker
    mine = [g for g in b.grants.grants if g.delegate.principal_id == who] if b.grants.established else []
    if not b.grants.established:
        c.add(rc.PC_WORKER_GRANT, NOT_CHECKED, f"the task's grants were not established ({b.grants.problem})"[:400],
              blocking=True)
    elif not mine:
        c.add(rc.PC_WORKER_GRANT, NOT_CHECKED, f"the authorization server holds {len(b.grants.grants)} grant(s) for "
                                               f"this task and none for {who}: no delegation to the registered worker "
                                               f"is on record (evidence item {b.grants.evidence_id})", blocking=True)
    else:
        c.add(rc.PC_WORKER_GRANT, PASS, f"the authorization server holds {len(mine)} grant(s) of this task for {who} "
                                        f"({', '.join(g.grant_id[:60] for g in mine[:3])}; evidence item "
                                        f"{b.grants.evidence_id})")
        c.corroborated.append(f"{len(mine)} grant(s) of this task to {who} (authorization server)")

    # (3b) everything the enforcement point attributed to the task is by that principal. A read the
    # task's own volume cut short (AA-050) still shows somebody else when what was kept shows it.
    exchanges = [o.data for o in xview.exchanges] if xview.configured and (xview.complete or xview.partial) else []
    decisions = [d for d in dview.decisions if d.task_id == task_id] if dview.configured else []
    whole = xview.configured and xview.complete and dview.configured and dview.complete
    by_x = [e for e in exchanges if e.get("principal_id") == who]
    by_d = [d for d in decisions if d.principal.principal_id == who]
    nameless = [e for e in exchanges if not isinstance(e.get("principal_id"), str)]
    others = sorted({str(e["principal_id"])[:60] for e in exchanges if isinstance(e.get("principal_id"), str)
                     and e["principal_id"] != who}
                    | {d.principal.principal_id[:60] for d in decisions if d.principal.principal_id != who})
    if others:
        c.add(rc.PC_ACTIVITY_BY_WORKER, FAIL, f"the enforcement point recorded {len(exchanges) - len(by_x) - len(nameless)} "
                                              f"exchange(s) and {len(decisions) - len(by_d)} decision(s) of this task by "
                                              f"{', '.join(others[:3])}, not by the registered worker {who}")
    elif not whole:
        c.add(rc.PC_ACTIVITY_BY_WORKER, NOT_CHECKED, "the enforcement point's exchange records or its decision log "
                                                     "were not read whole, so it cannot be said that everything "
                                                     "recorded for this task is by the registered worker",
              blocking=True)
    elif nameless:
        c.add(rc.PC_ACTIVITY_BY_WORKER, NOT_CHECKED, f"{len(nameless)} exchange record(s) of this task do not name "
                                                     f"the principal whose token made the request", blocking=True)
    elif not by_x and not by_d:
        c.add(rc.PC_ACTIVITY_BY_WORKER, NOT_CHECKED, "does not apply: the enforcement point recorded no exchange and "
                                                     "no decision for this task")
    else:
        c.add(rc.PC_ACTIVITY_BY_WORKER, PASS, f"all {len(by_x)} exchange(s) and {len(by_d)} decision(s) the "
                                              f"enforcement point recorded for this task are by {who}")
    _corroboration(c, task_id, xview, dview, b, who, whole)


_WRITES_UNACCOUNTED = frozenset({rc.AZ_WRITE_WITHOUT_ALLOW_DECISION, rc.AZ_TASK_RECORD_UNDER_UNLISTED_GRANT})
#: the write join was not made, or not on usable evidence
_WRITES_UNKNOWN = frozenset({rc.AZ_WRITE_EVIDENCE_INCOMPLETE, rc.AZ_WRITE_EVIDENCE_STALE, rc.AZ_WRITE_JOIN_NOT_POSSIBLE,
                             rc.AZ_DECISION_LOG_INCOMPLETE, rc.AZ_SOURCE_CONTRADICTS_DECISION_LOG,
                             rc.AZ_GRANTS_NOT_ESTABLISHED, rc.AZ_NO_GRANT_FOR_TASK, rc.AZ_GRANT_TREE_EXCESSIVE,
                             rc.AZ_DECISION_SOURCE_NOT_CONFIGURED, rc.AZ_INVALID_TASK_WINDOW,
                             rc.AZ_GRANTS_CHANGED_DURING_VERIFICATION, rc.AZ_VERIFIER_INTERNAL_ERROR})


def _corroboration(c: _Checks, task_id: str, xview: ExchangeView, dview: DecisionView, b: Binding, who: str,
                   whole: bool) -> None:
    """(4) AA-050: the registered worker's own allowed MCP tool calls for this task, inside the task
    window, one exchange to one allow decision; and every write the system of record holds for
    the task accounted for by an allowed decision."""
    codes = set(b.write_findings) if b.write_findings is not None else None
    if codes is not None and codes & _WRITES_UNACCOUNTED:
        bad = sorted(codes & _WRITES_UNACCOUNTED)
        c.add(rc.PC_CORROBORATED, FAIL, f"the system of record holds a write for this task that no allowed decision "
                                        f"accounts for, so it was not made through an allowed MCP call (authorization "
                                        f"finding {', '.join(bad)})")
        return
    if not whole:
        unread = []
        if not (xview.configured and xview.complete):
            unread.append("the exchange records were not read whole")
        if not (dview.configured and dview.complete):
            unread.append("the decision log was not read whole")
        c.add(rc.PC_CORROBORATED, NOT_CHECKED, (f"no allowed MCP tool call by {who} for this task can be shown: "
                                                + "; ".join(unread))[:600], blocking=True)
        return
    if b.started_at is None or b.completed_at is None:
        c.add(rc.PC_CORROBORATED, NOT_CHECKED, "the task window given to the verifier is not valid, so no record can "
                                               "be placed inside it", blocking=True)
        return
    lo = b.started_at - dt.timedelta(seconds=b.tolerance_s)
    hi = b.completed_at + dt.timedelta(seconds=b.tolerance_s)

    def inside(at: Any) -> bool:
        try:
            return lo <= aa.parse_ts(at) <= hi
        except (aa.ContractError, TypeError):
            return False
    allows = {d.decision_id: d for d in dview.decisions
              if d.task_id == task_id and d.decision is aa.Decision.ALLOW and d.principal.principal_id == who
              and _path(d) in (None, MCP_PATH)}
    named: dict[str, list[aa.ExecutionObservation]] = {}
    for o in xview.exchanges:
        e = o.data
        if e.get("method") == TOOL_CALL and isinstance(e.get("decision_id"), str):
            named.setdefault(e["decision_id"], []).append(o)
    matched = [(allows[did], got[0]) for did, got in named.items() if did in allows and len(got) == 1
               and got[0].data.get("principal_id") == who and _answered(got[0].data)]
    calls = [(d, o) for d, o in matched if inside(d.at) and inside(o.at)]
    outside = len(matched) - len(calls)
    if not calls:
        why = (f"no record the worker does not control shows {who} taking part in this task through MCP: no allowed "
               f"MCP tool call by it for this task, inside the task window and matched to one allow decision, is on "
               f"record (evidence item {xview.evidence_id}). A grant redemption, denied calls, tools/list or "
               f"refused writes at another door do not count")
        if outside:
            why += f"; {outside} such call(s) lie outside the task window"
        c.add(rc.PC_CORROBORATED, NOT_CHECKED, why[:600], blocking=True)
        return
    if codes is None or codes & _WRITES_UNKNOWN:
        why = "the authorization section's join of the writes to decisions was not supplied" if codes is None else \
            f"authorization finding {', '.join(sorted(codes & _WRITES_UNKNOWN))}"
        c.add(rc.PC_CORROBORATED, NOT_CHECKED, f"{len(calls)} allowed MCP tool call(s) by {who} are on record, but it "
                                               f"cannot be said that every write the system of record holds for this "
                                               f"task is accounted for by one ({why})"[:600], blocking=True)
        return
    c.add(rc.PC_CORROBORATED, PASS, f"{len(calls)} allowed MCP tool call(s) by {who} for this task, inside the task "
                                    f"window, each the only exchange naming its allow decision "
                                    f"({', '.join(d.decision_id[:40] for d, _ in calls[:3])}; evidence item "
                                    f"{xview.evidence_id}); every write the system of record holds for this task is "
                                    f"accounted for by an allowed decision")
    c.corroborated.append(f"{len(calls)} allowed MCP tool call(s) by {who} for this task, each matched to one allow "
                          f"decision, inside the task window (enforcement point)")


def _alias_only(card: aa.ExecutionObservation, b: Binding) -> bool:
    """AA-051: every JSONRPC URL the card announces that is not the registered server differs from it
    only in naming another loopback host (localhost, 127.0.0.1, ::1) at the same scheme and port."""
    from .registry import LOOPBACK_NAMES, normal_a2a_url
    from urllib.parse import urlsplit
    urls = card.data.get("jsonrpc_urls")
    if b.worker is None or not isinstance(urls, list) or not urls:
        return False
    want = urlsplit(b.worker.a2a_url)
    for u in urls:
        try:
            got = urlsplit(normal_a2a_url(u))
        except ValueError:
            return False
        if (got.scheme, got.hostname, got.port) == (want.scheme, want.hostname, want.port):
            continue
        if got.scheme != want.scheme or got.port != want.port or got.hostname not in LOOPBACK_NAMES \
                or want.hostname not in LOOPBACK_NAMES:
            return False
    return True


def scope_sentence(a2a: A2AView, b: Binding, corroborated: list[str], activity: bool = True) -> str:
    """What the protocol conclusion of this report covers, in full. Always the same four parts.
    `activity`: whether a record the worker does not control shows it taking part (AA-050: an
    allowed MCP tool call of this task, matched to its decision, inside the task window). A grant to the worker shows that it was delegated to, not that it
    did anything, so a grant alone is stated as that and nothing else."""
    if b.worker is None:
        observed = "no A2A server was observed, because the requester registered no worker for this task"
    elif a2a.observed_url == b.worker.a2a_url:
        observed = (f"the verifier observed the A2A server at {b.worker.a2a_url}, whose identity (worker "
                    f"{b.worker.principal_id}) the requester registered for this task")
    else:
        observed = (f"the requester registered the A2A server at {b.worker.a2a_url} (worker {b.worker.principal_id}) "
                    f"for this task; the verifier did not observe it")
    if corroborated and activity:
        shown = "Corroborated by records the worker does not control: " + "; ".join(corroborated)
    elif corroborated:
        shown = ("Nothing here is corroborated by records the worker does not control except the delegation "
                 "itself: " + "; ".join(corroborated) + "; nothing shows the worker taking part")
    else:
        shown = "Nothing here is corroborated by records the worker does not control"
    return f"{SCOPE_PREFIX}{observed}. {SCOPE_A2A}. {shown}. {SCOPE_NOT_SHOWN}."


def unattributed_statement(u: UnattributedView) -> list[str]:
    """AA-045, AA-049 (R5-01): information, never a failure of this task."""
    if not u.read:
        return [f"The enforcement point's count of MCP requests it could not attribute to any task was not read "
                f"({str(u.problem)[:200]}). Such requests count against no task either way."]
    if u.total == 0:
        return []
    parts = ", ".join(f"{reason}: {n}" for reason, n in u.by_reason)
    return [f"The enforcement point saw {u.total} MCP request(s) it could not attribute to any task in the minutes "
            f"the task window touches ({parts}). They count against no task: nothing ties them to this task or to "
            f"its worker. A request whose token the enforcement point resolved later is in its own task's records."]


def build_protocol(task_id: str, a2a: A2AView, xview: ExchangeView, dview: DecisionView,
                   supplied: tuple[aa.ExecutionObservation, ...], *, expected_a2a_version: str,
                   expected_mcp_version: str, binding: Binding | None = None
                   ) -> tuple[aa.ProtocolSection, list[str]]:
    b = binding if binding is not None else Binding()
    c = _Checks()
    _a2a_checks(c, a2a, expected_a2a_version, b)
    _self_reported(c, task_id, a2a, supplied, expected_a2a_version)
    _mcp_checks(c, task_id, xview, dview, expected_mcp_version, b)
    _binding_checks(c, task_id, xview, dview, b)
    section, limits = c.section(scope_sentence(a2a, b, c.corroborated, c.result(rc.PC_CORROBORATED) == PASS))
    return section, limits + unattributed_statement(b.unattributed)


_MAX_CLAIM_CHARS = 200


def build_claim(task_id: str, a2a: A2AView, supplied: tuple[aa.ExecutionObservation, ...],
                results: tuple[aa.CriterionResult, ...]) -> tuple[aa.ClaimSection, list[str]]:
    """The agent's claim, compared with the outcome results, which are already final when this
    runs. From the claim artifact the verifier read itself if it read the task (the latest task's;
    a claim that does not name this task, or whose state is not a string, is no claim); otherwise
    the latest supplied `agent_claim` observation, marked self-reported.

    claimed completed: all verified -> consistent; any contradicted or stale -> inconsistent;
                       otherwise (some not establishable, none refuted) -> not_comparable.
    claimed failed:    all verified -> inconsistent; any contradicted or stale -> consistent;
                       otherwise -> not_comparable.
    no claim, a non-string claim, or any other state -> not_comparable."""
    limits: list[str] = []
    none = aa.ClaimSection(claimed_state=None, claim_consistent_with_outcome="not_comparable")
    if a2a.configured and a2a.problem is None and a2a.found_tasks():
        limits.append(CLAIM_OWN_READ)
        last = a2a.found_tasks()[-1].data.get("a2a_task_id")
        own = [o for o in a2a.probes("claim_artifact") if o.data.get("a2a_task_id") == last]
        claimed = own[-1].data.get("claimed_state") if own and own[-1].data.get("names_this_task") is True \
            and own[-1].data.get("claim_artifacts") == 1 else None
    else:
        claims = [o for o in supplied if o.task_id == task_id and o.kind is OK.AGENT_CLAIM]
        claims.sort(key=lambda o: aa.parse_ts(o.at))
        if not claims:
            return none, limits
        limits.append(CLAIM_SELF_REPORTED)
        values = [o.data.get("claimed_state") for o in claims]
        if len({aa.canonical_json(v, allow_fractional=True) for v in values}) > 1:
            limits.append("The agent made more than one differing claim; only the latest is recorded.")
        claimed = values[-1]
    if not isinstance(claimed, str):
        return none, limits
    state = STATE_NAMES.get(claimed)
    statuses = [r.status for r in results]
    S = aa.CriterionStatus
    all_verified = bool(statuses) and all(s is S.VERIFIED for s in statuses)
    refuted = any(s in (S.CONTRADICTED, S.STALE_INAPPLICABLE) for s in statuses)
    if state == COMPLETED:
        consistency = "consistent" if all_verified else "inconsistent" if refuted else "not_comparable"
    elif state == FAILED:
        consistency = "inconsistent" if all_verified else "consistent" if refuted else "not_comparable"
    else:
        consistency = "not_comparable"
    return aa.ClaimSection(claimed_state=claimed[:_MAX_CLAIM_CHARS],
                           claim_consistent_with_outcome=consistency), limits
