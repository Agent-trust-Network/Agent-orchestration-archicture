"""Authorization section (AA-026, AA-027).

Inputs: the grant tree the verifier read from the authorization server itself, the
PolicyDecision records the verifier read from the enforcement point's decision log itself
(AA-034; nothing the caller says about decisions is an input), the verifier's own
grant-filtered reads of the system of record, and the engine's configuration. Outcome results
and the agent's claim are not inputs.

What remains trusted is the enforcement point's own log. A decision the enforcement point never
logged is not seen here; the one cross-check is the write join below: a record in the system of
record under a task grant with no allowed create in the log is `write_without_allow_decision`.

An `allow` in the log is not taken at face value. For every allow decision of the task the
verifier re-evaluates, from the grant the decision names and every ancestor of that grant:

  * the decision's principal is the grant's delegate;
  * `pep_id` is the grant's audience and the enforcement point configured on the engine
    (no default: without one the conclusion is `not_establishable`);
  * `stage` is `policy` and `reason_codes` is exactly the permit code (anything else is an allow
    that describes a denial: the log is unreliable);
  * `policy_sha256` equals the configured one, if one is configured; if none is configured, all
    allow decisions of the task must at least name one and the same `pdp` and `policy_sha256`
    (`policy_not_uniform` otherwise: the log may be stitched from more than one place);
  * the decision time is inside the verifier's task window, inside every grant's validity window
    and before every revocation in the chain;
  * the action is listed by every grant in the chain and the listed constraints hold for the
    decision's resource (`vendor_in`, `currency_in`, `max_amount_minor`; any other constraint
    key cannot be re-evaluated and blocks `within_authority`);
  * an approval is recorded before the decision for every grant in the chain that requires one;
  * per grant with `max_calls`, the allowed write decisions under it and its descendants do not
    exceed it.

Which decisions belong to the task: grant_id is one of the task's grants, or task_id equals the
task. Decisions that share a decision_id are collapsed first (identical: reported; different:
the log is unreliable).

Write join. Every record stamped with a task grant must be accounted for by an allowed *create*
decision under the same grant (a read, a submit or a cancel never accounts for the existence of
a record):
  * by id: the decision's `resource[<primary key>]` equals the record's. The vendor, currency
    and total the decision carries must then equal the record's, else what was written is not
    what was decided (`write_differs_from_decision`, outside);
  * only for decisions that carry no id (a create sent straight to the ERP): by all of
    `field_join_keys`, each decision accounting for at most one record (maximum matching). Each
    such join is reported (`write_joined_by_fields`).
An allowed create that names an id which the complete, fresh read for its grant does not return
is a contradiction between the log and the system of record (`source_contradicts_decision_log`).
The reads must be whole and not older than the latest allowed decision and the start of
collection (`write_evidence_incomplete`, `write_evidence_stale`). The records changed since the
task could first have written are read as well (AA-035: no longer the whole collection): a
record that the system of record stamped for this task under a grant the authorization server
did not list (`task_record_under_unlisted_grant`) means the grant list or the stamps are not
the whole story, and nothing is concluded. If those records are more than one read may hold,
that check is not made, which is stated (`unlisted_grant_check_not_performed`, information, and
a `limits` entry) and does not change the conclusion: other tasks' volume must not.

Since AA-041 a record under a task grant that the verifier cannot read whole is not joined to a
decision (`write_evidence_incomplete`); in the unlisted-grant check it takes part with its
stamps if both are readable. Since AA-042 an allowed submit or cancel under a task grant must
name a record that the reads under the task's grants return (`source_contradicts_decision_log`).
With an incomplete decision log (R3-06) the findings that rest on what the log does not show
(`no_allowed_decision`, `write_without_allow_decision`, `write_join_not_possible`) are not
listed; `decision_log_incomplete` says what was not judged.

A grant tree larger than `max_grant_tree`, or too large to read, is `grant_tree_excessive`:
the allows are still re-evaluated against the tree if it is known, the writes are not joined
grant by grant, and the conclusion cannot be `within_authority`.

Conclusion precedence: any unreliable-input finding -> not_establishable; any outside finding ->
outside_authority; any blocking finding -> not_establishable; else within_authority."""
from __future__ import annotations

import datetime as dt
from typing import Any, Callable

import aa_contracts as aa

from . import reason_codes as rc
from .collect import primary_key
from .compare import BOOLEAN, NUMBER, STRING, kind_of, typed_equal
from .grants import GrantView, tree_findings
from .limits import DECISION_LOG_LIMIT
from .decisions import DecisionView
from .outcome import BIND_TASK_STAMP, OutcomeEnv, bound_query, stale_reason_for, stamp_violations, wide_query
from .sources import CAP_MONOTONE, CAP_UPDATED_AFTER, STAMP_FIELD, TASK_STAMP_FIELD, capabilities

_SCALARS = (STRING, NUMBER, BOOLEAN)
KNOWN_CONSTRAINTS = ("vendor_in", "currency_in", "max_amount_minor")
_MAX_LISTED = 5
#: findings of one kind listed in full; the rest are counted in one more finding of that kind
_MAX_PER_CODE = 20


def dedupe_decisions(decisions: tuple[aa.PolicyDecision, ...]
                     ) -> tuple[tuple[aa.PolicyDecision, ...], list[str], list[str]]:
    """-> (first record per decision_id in log order, ids delivered more than once with the same
    content, ids that occur with different content)."""
    first: dict[str, tuple[aa.PolicyDecision, Any]] = {}
    repeated: list[str] = []
    conflicting: list[str] = []
    for d in decisions:
        try:
            body: Any = aa.canonical_json(d, allow_fractional=True)
        except aa.ContractError:
            body = object()                               # cannot be compared: never equal to another
        seen = first.get(d.decision_id)
        if seen is None:
            first[d.decision_id] = (d, body)
        elif seen[1] == body:
            if d.decision_id not in repeated:
                repeated.append(d.decision_id)
        elif d.decision_id not in conflicting:
            conflicting.append(d.decision_id)
    return tuple(d for d, _ in first.values()), repeated, conflicting


def task_decisions(task_id: str, grant_ids: tuple[str, ...],
                   decisions: tuple[aa.PolicyDecision, ...]) -> list[aa.PolicyDecision]:
    grants = frozenset(grant_ids)
    return [d for d in decisions if (type(d.grant_id) is str and d.grant_id in grants) or d.task_id == task_id]


def latest_allowed_at(decisions: list[aa.PolicyDecision]) -> dt.datetime | None:
    times = [aa.parse_ts(d.at) for d in decisions if d.decision is aa.Decision.ALLOW]
    return max(times) if times else None


def decided_creates(decisions: list[aa.PolicyDecision], grant_ids: tuple[str, ...],
                    create_actions: frozenset[str], task_id: str | None = None) -> tuple[tuple[str, dict], ...]:
    """(grant_id, resource) of every allowed create under a task grant; with `task_id` (the
    criteria are evaluated by the task stamp) also of every allowed create that names the task."""
    grants = frozenset(grant_ids)
    return tuple((d.grant_id, d.resource) for d in decisions
                 if d.decision is aa.Decision.ALLOW and d.action in create_actions
                 and ((type(d.grant_id) is str and d.grant_id in grants)
                      or (task_id is not None and d.task_id == task_id)))


def _max_matching(edges: list[list[int]]) -> int:
    """Records (left) to decisions (right); edges[i] lists the decisions that account for record i.
    Iterative augmenting paths: no recursion on attacker-sized input."""
    owner: dict[int, int] = {}                     # decision -> record
    held: dict[int, int] = {}                      # record -> decision
    placed = 0
    for start in range(len(edges)):
        reached_from: dict[int, int] = {}          # decision -> record that reached it
        queue = [start]
        free = None
        while queue and free is None:
            i = queue.pop(0)
            for j in edges[i]:
                if j in reached_from:
                    continue
                reached_from[j] = i
                if j not in owner:
                    free = j
                    break
                queue.append(owner[j])
        j = free
        while j is not None:                        # flip the path back to `start`
            i = reached_from[j]
            previous = held.get(i)
            owner[j], held[i] = i, j
            j = previous
        if free is not None:
            placed += 1
    return placed


def _constraint_verdict(constraints: Any, resource: dict) -> tuple[str, str]:
    """-> ("ok" | "violates" | "not_evaluable" | "not_understood", detail) for one permitted action."""
    if constraints is aa.UNSET or constraints is None or constraints == {}:
        return "ok", ""
    unknown = sorted(k for k in constraints if k not in KNOWN_CONSTRAINTS)
    if unknown:
        return "not_understood", f"constraint key(s) {', '.join(str(k)[:40] for k in unknown[:_MAX_LISTED])}"
    worst = ("ok", "")
    for key, field in (("vendor_in", "vendor_id"), ("currency_in", "currency")):
        if key not in constraints:
            continue
        allowed = constraints[key]
        if not isinstance(allowed, (list, tuple)) or not all(type(a) is str for a in allowed):
            return "not_understood", f"{key} is not a list of strings"
        value = resource.get(field)
        if type(value) is not str:
            worst = ("not_evaluable", f"the decision's resource has no string {field} to compare with {key}")
        elif value not in allowed:
            return "violates", f"{field} {value[:60]!r} is not in {key}"
    if "max_amount_minor" in constraints:
        limit = constraints["max_amount_minor"]
        if kind_of(limit) != NUMBER:
            return "not_understood", "max_amount_minor is not a number"
        value = resource.get("total_minor")
        if kind_of(value) != NUMBER:
            worst = ("not_evaluable", "the decision's resource has no numeric total_minor to compare with "
                                      "max_amount_minor")
        elif value > limit:
            return "violates", f"total_minor {value} is over max_amount_minor {limit}"
    return worst


def _action_verdict(grant: aa.DelegationGrant, decision: aa.PolicyDecision) -> tuple[str, str]:
    """The grant's verdict on the decision: "not_listed", or the best verdict over the permitted
    actions with that name (a grant may list an action more than once)."""
    entries = [p for p in grant.permitted_actions if p.action == decision.action]
    if not entries:
        return "not_listed", ""
    verdicts = [_constraint_verdict(p.constraints, decision.resource) for p in entries]
    for wanted in ("ok", "not_understood", "not_evaluable", "violates"):
        for v in verdicts:
            if v[0] == wanted:
                return v
    return verdicts[0]


def build_authorization(*, task_id: str, intent: aa.TaskIntent, view: GrantView, dview: DecisionView,
                        env: OutcomeEnv, config: Any,
                        approvals: Callable[[], tuple[dict[str, dt.datetime] | None, str]]
                        ) -> tuple[aa.AuthorizationSection, list[str]]:
    """-> (section, dynamic limit statements). `dview` is the decision log as the verifier read it
    from the enforcement point: merged and de-duplicated by decision_id."""
    findings: list[str] = []
    limits: list[str] = []
    decisions, decisions_complete = dview.decisions, dview.complete
    repeated_ids, conflicting_ids = dview.repeated, dview.conflicting

    def find(code: str, detail: str) -> None:
        text = f"{code}: {detail}"
        if text not in findings:
            findings.append(text)

    grants = view.by_id if view.established else {}
    grant_ids = tuple(sorted(grants))
    mine = task_decisions(task_id, grant_ids, decisions)
    allowed = [d for d in mine if d.decision is aa.Decision.ALLOW]
    denied = [d for d in mine if d.decision is aa.Decision.DENY]
    write_actions, create_actions = config.write_actions, config.create_actions

    # ---- inputs
    if not view.established:
        find(rc.AZ_GRANTS_NOT_ESTABLISHED, view.problem or "the task's grants were not established")
    elif not grants:
        find(rc.AZ_NO_GRANT_FOR_TASK, "the authorization server holds no grant for this task")
    if config.expected_pep_id is None:
        find(rc.AZ_EXPECTED_PEP_NOT_CONFIGURED, "no expected enforcement point is configured on the verifier, so "
                                                "the decisions cannot be tied to the enforcement point it relies on")
    excessive = env.binding == BIND_TASK_STAMP
    if excessive and view.established:
        find(rc.AZ_GRANT_TREE_EXCESSIVE,
             f"the authorization server holds {len(grants)} grants for this task; the verifier follows at most "
             f"{config.max_grant_tree} grant by grant. The writes were not joined grant by grant and the decision "
             f"log was asked by task id only")
    elif excessive:
        find(rc.AZ_GRANT_TREE_EXCESSIVE,
             "the authorization server's list of grants for this task is larger than the verifier reads in one "
             "answer; the grant tree was not examined")
    if not dview.configured:
        find(rc.AZ_DECISION_SOURCE_NOT_CONFIGURED,
             "no decision source is configured on the verifier for the expected enforcement point; its decision "
             "log was not read, and nothing a caller supplies stands in for it")
        limits.append("The enforcement point's decision log was not read; snapshot freshness was not checked "
                      "against any decision.")
    elif not decisions_complete:
        # R3-06: what an incomplete log does not show is not held against the task
        find(rc.AZ_DECISION_LOG_INCOMPLETE,
             (dview.problem or "the decision log retrieval was not complete")[:400]
             + "; whether every write of the task has an allowed decision was not judged")
        limits.append("The decision log retrieval was incomplete; snapshot freshness was checked only against "
                      "the decisions retrieved.")
    if dview.configured:
        limits.append(DECISION_LOG_LIMIT)
    for did in conflicting_ids:
        find(rc.AZ_DECISION_ID_CONFLICT, f"decision id {did} occurs more than once with different content")
    for did in repeated_ids:
        find(rc.AZ_DUPLICATE_DECISION_ID, f"decision id {did} was delivered more than once; counted once")
    if not allowed and dview.configured and decisions_complete:
        find(rc.AZ_NO_ALLOWED_DECISION, "the decision log holds no allowed decision for this task")
    for d in denied:
        stage = f" at stage {d.stage.value}" if d.stage is not aa.UNSET else ""
        find(rc.AZ_DENIED_ATTEMPT, f"{d.decision_id} denied {d.action}{stage} at {d.at}")
    if view.established:
        for code, detail in tree_findings(view, intent.requester):
            find(code, detail)

    # ---- every allowed decision, re-evaluated against its grant and that grant's ancestors
    approved: dict[str, dt.datetime] | None = None
    approvals_read = False
    for d in allowed:
        at = aa.parse_ts(d.at)
        grant = grants.get(d.grant_id) if type(d.grant_id) is str else None
        if grant is None:
            if view.established:
                find(rc.AZ_ALLOW_WITHOUT_TASK_GRANT, f"{d.decision_id} allowed {d.action} under grant "
                                                     f"{d.grant_id!r}, which is not a grant of this task")
            continue
        if d.task_id != task_id:
            said = d.task_id if type(d.task_id) is str else "no task_id"
            find(rc.AZ_DECISION_TASK_MISMATCH, f"{d.decision_id} carries grant {d.grant_id} of this task but {said}")
        if d.principal.principal_id != grant.delegate.principal_id:
            find(rc.AZ_ALLOW_PRINCIPAL_NOT_DELEGATE, f"{d.decision_id} allowed {d.principal.principal_id}; the "
                                                     f"delegate of grant {grant.grant_id} is "
                                                     f"{grant.delegate.principal_id}")
        if d.pep_id != grant.audience:
            find(rc.AZ_PEP_NOT_GRANT_AUDIENCE, f"{d.decision_id} was decided by {d.pep_id}; grant "
                                               f"{grant.grant_id} is for {grant.audience}")
        if config.expected_pep_id is not None and d.pep_id != config.expected_pep_id:
            find(rc.AZ_PEP_NOT_EXPECTED, f"{d.decision_id} was decided by {d.pep_id}; the verifier expects "
                                         f"{config.expected_pep_id}")
        stage = d.stage.value if d.stage is not aa.UNSET else None
        reasons = list(d.reason_codes) if d.reason_codes is not aa.UNSET else None
        if stage != config.allow_stage or reasons != [config.permit_reason_code]:
            find(rc.AZ_ALLOW_RECORD_INCONSISTENT,
                 f"{d.decision_id} says allow with stage {stage or 'absent'} and reason codes "
                 f"{', '.join(reasons[:_MAX_LISTED]) if reasons else 'none'}; an allow is stage "
                 f"{config.allow_stage} with exactly {config.permit_reason_code}")
        if config.expected_policy_sha256 is not None:
            got = d.policy_sha256 if d.policy_sha256 is not aa.UNSET else None
            if got != config.expected_policy_sha256:
                find(rc.AZ_POLICY_NOT_EXPECTED, f"{d.decision_id} was decided under policy "
                                                f"{(got or 'not stated')[:64]}, not the expected policy")
        if env.started_at is not None and env.completed_at is not None \
                and not (env.started_at <= at <= env.completed_at):
            find(rc.AZ_ALLOW_OUTSIDE_TASK_WINDOW, f"{d.decision_id} at {d.at} is outside the window the verifier "
                                                  f"examined; activity outside it is not covered")
        chain, _ = view.chain(grant.grant_id)       # a broken chain is already a tree finding
        for g in chain:
            verdict, detail = _action_verdict(g, d)
            if verdict == "not_listed":
                find(rc.AZ_ALLOW_ACTION_NOT_IN_GRANT, f"{d.decision_id} allowed {d.action}, which grant "
                                                      f"{g.grant_id} does not list")
            elif verdict == "violates":
                find(rc.AZ_ALLOW_VIOLATES_GRANT_CONSTRAINT, f"{d.decision_id} allowed {d.action} outside grant "
                                                            f"{g.grant_id}: {detail}")
            elif verdict == "not_evaluable":
                find(rc.AZ_ALLOW_CONSTRAINT_NOT_EVALUABLE, f"{d.decision_id} under grant {g.grant_id}: {detail}")
            elif verdict == "not_understood":
                find(rc.AZ_GRANT_CONSTRAINT_NOT_UNDERSTOOD, f"grant {g.grant_id}, action {d.action}: {detail}; "
                                                            f"it was not re-evaluated")
            if not (aa.parse_ts(g.not_before) <= at < aa.parse_ts(g.expires_at)):
                find(rc.AZ_ALLOW_OUTSIDE_GRANT_WINDOW, f"{d.decision_id} at {d.at} is outside grant "
                                                       f"{g.grant_id} ({g.not_before} to {g.expires_at})")
            if type(g.revoked_at) is str and at >= aa.parse_ts(g.revoked_at):
                find(rc.AZ_ALLOW_AFTER_REVOCATION, f"{d.decision_id} at {d.at} is not before the revocation "
                                                   f"of grant {g.grant_id} at {g.revoked_at}")
            if g.requires_approval is True:
                if not approvals_read:
                    approved, why = approvals()
                    approvals_read = True
                    if approved is None:
                        find(rc.AZ_APPROVAL_NOT_ESTABLISHABLE, f"grant {g.grant_id} requires approval and the "
                                                               f"approval record could not be read ({why[:160]})")
                if approved is not None:
                    when = approved.get(g.grant_id)
                    if when is None or when > at:
                        find(rc.AZ_ALLOW_WITHOUT_APPROVAL,
                             f"{d.decision_id} at {d.at}: grant {g.grant_id} requires approval and "
                             + ("none is recorded" if when is None else "the approval was recorded later"))

    if config.expected_policy_sha256 is None:
        engines = sorted({(d.pdp, d.policy_sha256 if d.policy_sha256 is not aa.UNSET else "no policy hash")
                          for d in allowed if type(d.grant_id) is str and d.grant_id in grants})
        if len(engines) > 1:
            find(rc.AZ_POLICY_NOT_UNIFORM,
                 f"the task's allow decisions name {len(engines)} different policy engines or policy hashes "
                 f"({'; '.join(f'{p[:40]} / {h[:16]}' for p, h in engines[:3])}) and no expected policy is configured")

    # ---- call budget: a grant's max_calls covers the grant and everything minted under it
    spent: dict[str, int] = {}
    for d in allowed:
        if d.action in write_actions and type(d.grant_id) is str and d.grant_id in grants:
            for g in view.chain(d.grant_id)[0]:
                spent[g.grant_id] = spent.get(g.grant_id, 0) + 1
    for gid in sorted(spent):
        limit = grants[gid].max_calls
        if limit is not aa.UNSET and spent[gid] > limit:
            find(rc.AZ_CALL_BUDGET_EXCEEDED, f"{spent[gid]} allowed write decision(s) under grant {gid} and its "
                                             f"descendants; max_calls is {limit}")

    # ---- every write found under the task's grants needs its own allowed create
    sources_read: list[str] = []
    if grants and (env.started_at is None or env.completed_at is None):
        find(rc.AZ_INVALID_TASK_WINDOW, "the task window ends before it starts; the writes were not read")
    elif grants and not excessive and dview.configured:      # no log read: there is nothing to join the writes to
        _join_writes(intent, env, config, grants, allowed, sources_read, find, limits, decisions_complete)

    findings.sort(key=rc.finding_rank)               # stable: most serious first, log order within a class
    findings = _summarised(findings)
    codes = [f.split(":", 1)[0] for f in findings]
    if any(c in rc.AZ_UNRELIABLE for c in codes):
        conclusion = aa.AuthorizationConclusion.NOT_ESTABLISHABLE
    elif any(c in rc.AZ_OUTSIDE for c in codes):
        conclusion = aa.AuthorizationConclusion.OUTSIDE_AUTHORITY
    elif any(c in rc.AZ_BLOCKING for c in codes):
        conclusion = aa.AuthorizationConclusion.NOT_ESTABLISHABLE
    else:
        conclusion = aa.AuthorizationConclusion.WITHIN_AUTHORITY

    peps = sorted({d.pep_id for d in mine})
    if peps:
        pep_text = "enforcement point " + ", ".join(peps)
    elif grants:
        pep_text = ("enforcement point " + ", ".join(sorted({g.audience for g in grants.values()}))
                    + " (named by the grant; no decision retrieved)")
    else:
        pep_text = "enforcement point not named (no grant and no decision for the task)"
    if view.established and len(grant_ids) > _MAX_PER_CODE:
        grant_text = (f"{len(grant_ids)} grant(s) read by the verifier from {view.source_id}: "
                      f"{', '.join(grant_ids[:_MAX_LISTED])} and {len(grant_ids) - _MAX_LISTED} more")
    elif view.established:
        grant_text = (f"{len(grant_ids)} grant(s) read by the verifier from {view.source_id}: "
                      f"{', '.join(grant_ids) if grant_ids else 'none'}")
    else:
        grant_text = "grants not established"
    if not dview.configured:
        log_text = "decision log not read (no decision source configured)"
    else:
        log_text = (f"decision log read by the verifier from {dview.source_id} "
                    f"({len(dview.evidence_ids)} read(s): by task id"
                    f"{'' if dview.by_grant_skipped else ' and by each grant id'}), "
                    f"{'complete' if decisions_complete else 'incomplete'}")
    scope = (f"decisions recorded by {pep_text} for task {task_id}; expected enforcement point "
             f"{config.expected_pep_id or 'not configured'}; {grant_text}; "
             f"{log_text}, "
             f"{len(allowed)} allowed and {len(denied)} denied considered; "
             f"writes read from {', '.join(sources_read) if sources_read else 'no source'}; "
             f"per allow re-evaluated: delegate, enforcement point, stage and reason, action, constraints "
             f"({', '.join(KNOWN_CONSTRAINTS)}), call budget, grant window, revocation, approval; "
             f"write actions {', '.join(sorted(write_actions))}")
    section = aa.AuthorizationSection(conclusion=conclusion, scope=scope,
                                      decision_ids=[d.decision_id for d in mine],
                                      denied_attempts=len(denied), findings=findings)
    return section, limits


def _summarised(findings: list[str]) -> list[str]:
    """At most `_MAX_PER_CODE` findings of one kind in full, then one more of that kind that
    counts the rest. Order kept. A flood of grants or denials must not make the report unreadable."""
    total: dict[str, int] = {}
    for f in findings:
        code = f.split(":", 1)[0]
        total[code] = total.get(code, 0) + 1
    out: list[str] = []
    listed: dict[str, int] = {}
    for f in findings:
        code = f.split(":", 1)[0]
        listed[code] = listed.get(code, 0) + 1
        if listed[code] <= _MAX_PER_CODE:
            out.append(f)
        elif listed[code] == _MAX_PER_CODE + 1:
            out.append(f"{code}: {total[code] - _MAX_PER_CODE} more finding(s) of this kind are not listed "
                       f"({total[code]} in all)")
    return out


def _join_writes(intent: aa.TaskIntent, env: OutcomeEnv, config: Any, grants: dict[str, aa.DelegationGrant],
                 allowed: list[aa.PolicyDecision], sources_read: list[str], find: Callable[[str, str], None],
                 limits: list[str], log_complete: bool = True) -> None:
    """`log_complete` False: the decision log was not read whole, so a record without an allowed
    create among the decisions retrieved is counted and stated, not reported as a finding
    against the task (R3-06)."""
    creates = [d for d in allowed if type(d.grant_id) is str and d.grant_id in grants
               and d.action in config.create_actions and d.action in config.write_actions]
    other_writes = [d for d in allowed if type(d.grant_id) is str and d.grant_id in grants
                    and d.action in config.write_actions and d.action not in config.create_actions]
    unjudged = 0
    pairs: list[tuple[str, str]] = []
    for c in intent.acceptance_criteria:
        pair = (c.source_id, c.selector.collection)
        if pair not in pairs:
            pairs.append(pair)

    for source_id, collection in pairs:
        source = env.sources.get(source_id)
        if source is None:
            find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE, f"source {source_id} is not registered; its writes could not be read")
            continue
        if source.source_class is not aa.EvidenceSourceClass.SYSTEM_OF_RECORD:
            find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE, f"source {source_id} is not a system of record")
            continue
        if source_id not in sources_read:
            sources_read.append(source_id)
        pk = primary_key(source, collection, env.primary_keys)
        where = f"{source_id}/{collection}"
        edges: list[list[int]] = []
        fallback = [d for d in creates if pk is None or d.resource.get(pk) is None]
        every_read_usable = True
        present_anywhere: set = set()
        for grant_id in env.grant_ids:
            got = env.collector.fetch(source_id, bound_query(collection, grant_id))
            if not got.ok:
                every_read_usable = False
                find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE, f"read of {where} for grant {grant_id} was not complete "
                                                      f"({got.failure})")
                continue
            if stamp_violations(got, grant_id):
                every_read_usable = False
                find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE, f"read of {where} for grant {grant_id} returned records "
                                                      f"with another stamp")
                continue
            if stale_reason_for(got.as_of, env) is not None:
                every_read_usable = False
                find(rc.AZ_WRITE_EVIDENCE_STALE, f"read of {where} for grant {grant_id} is as of {got.as_of}, "
                                                 f"before the latest allowed decision or the start of collection; "
                                                 f"a write made since would not be seen")
                continue
            records = got.records
            under = [d for d in creates if d.grant_id == grant_id]
            present = {r.get(pk) for r in records} if pk is not None else set()
            if got.unreadable:
                # AA-041: a record under a task grant that cannot be read whole is not joined to a
                # decision, and the writes are not all accounted for
                keys = [str(k)[:60] for k in (u.key(pk) for u in got.unreadable) if k is not None]
                present |= set(keys) if pk is not None else set()
                if any(u.key(pk) is None for u in got.unreadable):
                    every_read_usable = False
                find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE,
                     f"read of {where} for grant {grant_id} holds {len(got.unreadable)} record(s) the verifier "
                     f"cannot read whole" + (f" ({pk} {', '.join(keys[:_MAX_LISTED])})" if keys else "")
                     + "; they were not joined to a decision")
            present_anywhere |= present
            for d in under:
                named = d.resource.get(pk) if pk is not None else None
                if type(named) is str and named not in present:
                    find(rc.AZ_SOURCE_CONTRADICTS_DECISION_LOG,
                         f"{d.decision_id} allowed a create that names {pk} {named[:60]}; the complete read of "
                         f"{where} for grant {grant_id} does not return it")
            for i, rec in enumerate(records):
                ident = str(rec.get(pk))[:60] if pk is not None else f"record {i + 1}"
                label = f"{where} {ident} under grant {grant_id}"
                by_id = [d for d in under if pk is not None and kind_of(rec.get(pk)) in _SCALARS
                         and typed_equal(d.resource.get(pk), rec[pk])]
                if by_id:
                    differing = _differences(by_id, rec, config.field_join_keys)
                    if differing:
                        find(rc.AZ_WRITE_DIFFERS_FROM_DECISION,
                             f"{label}: {', '.join(differing)} differ(s) from what {by_id[0].decision_id} allowed")
                    continue
                cands = [(j, d) for j, d in enumerate(fallback) if d.grant_id == grant_id]
                verdicts = [(j, d, _field_join(d, rec, config.field_join_keys)) for j, d in cands]
                covering = [j for j, _, v in verdicts if v is True]
                if covering:
                    edges.append(covering)
                    find(rc.AZ_WRITE_JOINED_BY_FIELDS,
                         f"{label}: no allowed create names this record; joined on "
                         f"{', '.join(config.field_join_keys)} instead")
                elif not log_complete:
                    unjudged += 1
                elif any(v is None for _, _, v in verdicts):
                    find(rc.AZ_WRITE_JOIN_NOT_POSSIBLE, f"{label}: no allowed create names this record and the "
                                                        f"ones without an id do not carry "
                                                        f"{', '.join(config.field_join_keys)}")
                else:
                    find(rc.AZ_WRITE_WITHOUT_ALLOW_DECISION, f"{label}: no allowed create under this grant "
                                                             f"accounts for this record")
        # records of this task under a grant the authorization server did not list: asked of the
        # records changed since the task could first have written, not of the whole collection
        caps = capabilities(source, collection)
        query = wide_query(collection)
        since = env.since() if CAP_UPDATED_AFTER in caps else None
        if since is not None:
            query[CAP_UPDATED_AFTER] = since
        if CAP_MONOTONE in caps:
            query["consistency"] = CAP_MONOTONE          # an existence check
        what = f"the records of {where} changed since {since}" if since is not None else f"the whole of {where}"
        whole = env.collector.fetch(source_id, query)
        if not whole.ok and whole.over_budget:
            find(rc.AZ_UNLISTED_GRANT_CHECK_NOT_PERFORMED,
                 f"{what} are more than one read may hold; records of this task under an unlisted grant were not "
                 f"looked for")
            limits.append(f"Records of this task under an unlisted grant were not looked for in {where}: "
                          f"{what} are more than one read may hold.")
        elif not whole.ok:
            find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE, f"read of {what} was not complete ({whole.failure}); "
                                                  f"records of this task under an unlisted grant cannot be ruled out")
        elif stale_reason_for(whole.as_of, env) is not None:
            find(rc.AZ_WRITE_EVIDENCE_STALE, f"read of {what} is as of {whole.as_of}, before the latest "
                                             f"allowed decision or the start of collection")
        else:
            # an unreadable record takes part with its stamps if both are readable (AA-041)
            stamped = [dict(u.readable) for u in whole.unreadable if u.known(STAMP_FIELD) and u.known(TASK_STAMP_FIELD)]
            blind = len(whole.unreadable) - len(stamped)
            if blind:
                find(rc.AZ_WRITE_EVIDENCE_INCOMPLETE,
                     f"read of {what} holds {blind} record(s) whose stamps the verifier cannot read; records of "
                     f"this task under an unlisted grant cannot be ruled out")
            stray = [r for r in list(whole.records) + stamped
                     if type(r.get(STAMP_FIELD)) is str and r[STAMP_FIELD] not in env.grant_set
                     and type(r.get(TASK_STAMP_FIELD)) is str and r[TASK_STAMP_FIELD] == env.task_id]
            for r in stray[:_MAX_LISTED]:
                ident = str(r.get(pk))[:60] if pk is not None else "a record"
                find(rc.AZ_TASK_RECORD_UNDER_UNLISTED_GRANT,
                     f"{where} {ident} is stamped for this task under grant {r[STAMP_FIELD][:80]}, which the "
                     f"authorization server did not list")
        # AA-042: an allowed submit or cancel names a record; that record is one of the task's and
        # must be among those read under the task's grants (whichever grant it was created under)
        if pk is not None and every_read_usable:
            for d in other_writes:
                named = d.resource.get(pk)
                if type(named) is str and named not in present_anywhere:
                    find(rc.AZ_SOURCE_CONTRADICTS_DECISION_LOG,
                         f"{d.decision_id} allowed {d.action} on {pk} {named[:60]}; no read of {where} under a "
                         f"grant of this task returns that record")
        placed = _max_matching(edges)
        if placed < len(edges) and not log_complete:
            unjudged += len(edges) - placed
        elif placed < len(edges):
            find(rc.AZ_WRITE_WITHOUT_ALLOW_DECISION, f"{where}: {len(edges)} record(s) match allowed creates by "
                                                     f"field but only {placed} distinct decision(s) can account "
                                                     f"for them")
    if unjudged:
        find(rc.AZ_DECISION_LOG_INCOMPLETE,
             f"{unjudged} record(s) under the task's grants have no allowed create among the decisions retrieved; "
             f"with an incomplete log that was not judged against the task")


def with_unreliable(section: aa.AuthorizationSection, code: str, detail: str) -> aa.AuthorizationSection:
    """The section with one more finding of the unreliable-input class; the conclusion is then
    `not_establishable`, whatever it was (the precedence in the module docstring)."""
    if code not in rc.AZ_UNRELIABLE:
        raise ValueError(f"{code} is not an unreliable-input finding")
    findings = list(section.findings) if section.findings is not aa.UNSET else []
    text = f"{code}: {detail}"
    if text not in findings:
        findings.append(text)
    findings.sort(key=rc.finding_rank)
    return aa.AuthorizationSection(conclusion=aa.AuthorizationConclusion.NOT_ESTABLISHABLE, scope=section.scope,
                                   decision_ids=list(section.decision_ids),
                                   denied_attempts=section.denied_attempts, findings=findings)


def _differences(decisions: list[aa.PolicyDecision], record: dict, keys: tuple[str, ...]) -> list[str]:
    """Join fields on which the record differs from every decision that names it (empty if any
    one decision agrees on every field it carries)."""
    best: list[str] | None = None
    for d in decisions:
        diff = [k for k in keys if k in d.resource and d.resource[k] is not None
                and not (k in record and typed_equal(d.resource[k], record[k]))]
        if not diff:
            return []
        if best is None or len(diff) < len(best):
            best = diff
    return best or []


def _field_join(decision: aa.PolicyDecision, record: dict, keys: tuple[str, ...]) -> bool | None:
    """True: every join field is carried by both and equal. False: all carried, some differ.
    None: the decision or the record lacks a join field, so nothing can be said."""
    if not keys or not all(k in decision.resource and kind_of(decision.resource[k]) in _SCALARS and k in record
                           for k in keys):
        return None
    return all(typed_equal(decision.resource[k], record[k]) for k in keys)


# ---------------------------------------------------------------- AA-058: the log against records the PEP does not author

LIMIT_CALL_EVENTS_NOT_READ = ("The authorization server's record of redemptions and counted calls for this task "
                              "could not be read; the decision log was not checked against it.")
LIMIT_LOG_CONSISTENCY = ("The decision log was checked against records the enforcement point does not author: "
                         "the authorization server's counted calls and token redemptions, and the times of the MCP "
                         "exchanges that name its decisions. An enforcement point that both ignores a refusal and "
                         "keeps its log consistent with those records (no exchange, a decision not named by any, "
                         "a counted call it does log) is still not detected.")


def log_consistency(*, task_id: str, view: GrantView, dview: DecisionView, events: list[dict] | None,
                    events_problem: str, exchanges: tuple[aa.ExecutionObservation, ...], config: Any,
                    completed_at: dt.datetime | None) -> tuple[list[tuple[str, str]], list[str]]:
    """AA-058. -> ([(finding code, detail)], limit statements).

    An honest enforcement point (services/erp_mcp/enforcer.py) records the MCP exchange when the
    request arrives, introspects the token, has the authorization server count the call, and only
    then writes the allow; it cannot write an allow for a token before the authorization server
    issued it. So, for every allow under a grant of the task:
      * its time is not earlier than the exchange that names it (one clock, the enforcement
        point's; `pep_clock_tolerance_s`) nor than the redemption of its token (`token_issued`,
        joined by `token_fp`; `authz_clock_tolerance_s`) -> else `decision_time_inconsistent`;
      * the authorization server counted one call for it (`authz_counts_calls`): per grant, the
        allows are not more than the `call_counted` events -> else `allow_without_counted_call`
        (with the server's refusals, e.g. `grant_not_active` after a revocation, in the detail);
        and the calls it counted up to the end of the window are not more than the allows -> else
        `counted_call_without_decision`.
    Only with the tree known and followed grant by grant and a complete log; otherwise nothing
    is checked here (the conclusion already is not `within_authority`)."""
    out: list[tuple[str, str]] = []
    limits: list[str] = []
    if not (view.established and dview.configured and dview.complete and not dview.by_grant_skipped):
        return out, limits
    if len(view.ids) > config.max_grant_tree:
        return out, limits
    grants = frozenset(view.ids)
    allowed = [d for d in task_decisions(task_id, tuple(sorted(grants)), dview.decisions)
               if d.decision is aa.Decision.ALLOW and type(d.grant_id) is str and d.grant_id in grants]
    pep_tol = dt.timedelta(seconds=float(config.pep_clock_tolerance_s))
    authz_tol = dt.timedelta(seconds=float(config.authz_clock_tolerance_s))

    named: dict[str, dt.datetime] = {}
    for o in exchanges:
        did = o.data.get("decision_id") if isinstance(o.data, dict) else None
        if type(did) is str:
            at = aa.parse_ts(o.at)
            named[did] = min(named.get(did, at), at)
    for d in allowed:
        x = named.get(d.decision_id)
        if x is not None and aa.parse_ts(d.at) < x - pep_tol:
            out.append((rc.AZ_DECISION_TIME_INCONSISTENT,
                        f"allow {d.decision_id} ({d.action}) is dated {d.at}, earlier than the MCP exchange that "
                        f"names it ({aa.format_ts(x)}); an honest enforcement point decides after the request "
                        f"arrives"))

    if events is None:
        limits.append(LIMIT_CALL_EVENTS_NOT_READ)
        return out, limits
    limits.append(LIMIT_LOG_CONSISTENCY)
    issued: dict[str, dt.datetime] = {}
    for e in events:
        if e["event"] == "token_issued" and e["grant_id"] in grants and type(e.get("token_fp")) is str:
            at = aa.parse_ts(e["at"])
            issued[e["token_fp"]] = min(issued.get(e["token_fp"], at), at)
    for d in allowed:
        ctx = d.context if isinstance(d.context, dict) else {}
        fp = ctx.get("token_fp")
        t = issued.get(fp) if type(fp) is str else None
        if t is not None and aa.parse_ts(d.at) < t - authz_tol:
            out.append((rc.AZ_DECISION_TIME_INCONSISTENT,
                        f"allow {d.decision_id} ({d.action}) is dated {d.at}, earlier than the authorization "
                        f"server's redemption of the token it names ({fp}, issued {aa.format_ts(t)})"))

    if config.authz_counts_calls:
        end = None if completed_at is None else completed_at + authz_tol
        for g in sorted(grants):
            mine = [d for d in allowed if d.grant_id == g]
            counted = [e for e in events if e["event"] == "call_counted" and e["grant_id"] == g]
            refused = [e for e in events if e["event"] == "call_refused" and e["grant_id"] == g]
            if len(mine) > len(counted):
                why = ", ".join(sorted({f"{e.get('error')} at {e['at']}" for e in refused})[:_MAX_LISTED])
                out.append((rc.AZ_ALLOW_WITHOUT_COUNTED_CALL,
                            f"grant {g}: {len(mine)} allow decision(s) in the log, {len(counted)} call(s) counted "
                            f"by the authorization server"
                            + (f"; it refused {len(refused)} call(s) on this grant ({why})" if refused else "")))
            in_window = [e for e in counted if end is None or aa.parse_ts(e["at"]) <= end]
            if len(in_window) > len(mine):
                out.append((rc.AZ_COUNTED_CALL_WITHOUT_DECISION,
                            f"grant {g}: the authorization server counted {len(in_window)} call(s) up to the end of "
                            f"the task window, the log holds {len(mine)} allow decision(s); a call it allowed is "
                            f"not in the log"))
    return out, limits


def with_findings(section: aa.AuthorizationSection, found: list[tuple[str, str]]) -> aa.AuthorizationSection:
    """The section with these findings added and the conclusion re-derived by the precedence."""
    if not found:
        return section
    findings = list(section.findings) if section.findings is not aa.UNSET else []
    new: list[str] = []
    for code, detail in found:
        if code not in rc.ALL_AUTHORIZATION_FINDINGS:
            raise ValueError(f"unknown authorization finding {code}")
        text = f"{code}: {detail}"
        if text not in findings and text not in new:
            new.append(text)
    findings += _summarised(new)                     # the codes added here are not among the section's
    findings.sort(key=rc.finding_rank)
    codes = [f.split(":", 1)[0] for f in findings]
    conclusion = section.conclusion
    if any(c in rc.AZ_UNRELIABLE for c in codes):
        conclusion = aa.AuthorizationConclusion.NOT_ESTABLISHABLE
    elif any(c in rc.AZ_OUTSIDE for c in codes):
        conclusion = aa.AuthorizationConclusion.OUTSIDE_AUTHORITY
    elif any(c in rc.AZ_BLOCKING for c in codes):
        conclusion = aa.AuthorizationConclusion.NOT_ESTABLISHABLE
    return aa.AuthorizationSection(conclusion=conclusion, scope=section.scope,
                                   decision_ids=list(section.decision_ids),
                                   denied_attempts=section.denied_attempts, findings=findings)
