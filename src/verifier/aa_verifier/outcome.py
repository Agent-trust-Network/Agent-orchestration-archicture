"""Per-criterion outcome evaluation. Fixed precedence (first rule that applies decides):

 1. task window invalid                                  -> not_establishable invalid_task_window
 2. source not registered / not a system of record       -> not_establishable
 3. the source declares no fields for the collection     -> not_establishable collection_fields_not_declared
    selector, `field` or operand that can never hold     -> not_establishable criterion_unsatisfiable_selector
 4. bound_to_grant and the verifier's own grant read is not usable -> not_establishable grants_not_established
    bound_to_grant and the authorization server holds no grant     -> not_establishable no_grant_for_task
 5. any primary read failed / truncated / incomplete / malformed / timed out -> not_establishable
    (a read that repeats a record identity is malformed)
 6. a grant-filtered read returned a record with another stamp   -> not_establishable source_filter_violated
 7. snapshot as_of earlier than the latest allowed decision      -> stale_inapplicable snapshot_predates_task_activity
    snapshot as_of earlier than completed_at                     -> stale_inapplicable snapshot_predates_collection
 7a. bound, and the decision log (read by task) holds an allowed write of this task under a
    grant the authorization server did not list          -> not_establishable task_record_under_unknown_grant
 8. the decision log holds an allowed write naming a record that these complete, fresh reads do
    not return                                           -> not_establishable source_contradicts_decision_log
 9. a selected record has no usable updated_at/created_at        -> not_establishable record_timestamp_missing
10. window (per kind, see _decide)                               -> stale_inapplicable
11. no selected record (record_exists, field_*): other-grant check, then the kind's rule
    record_absent / count_equals about to verify or to report too few, and (AA-057)
    record_exists / field_* about to verify: the other-grant check first; a matching record with
    no stamp, or one of this task under a grant the authorization server did not list
                                                         -> not_establishable
12. typed comparison

The function takes criteria, grant ids, the window, the ids named by allowed writes and evidence
sources. It is never given the observations, so the agent's claim cannot reach it.

Unreadable records (AA-041, see collect.py). A record the verifier cannot canonicalise is not
among the records evaluated. It is left out of a criterion only if it provably is not selected:
a readable field of the selector's `match` differs, or (where the stamps decide) its readable
stamps say it is not this task's. If it may be selected, the criterion is `not_establishable
record_unreadable`, unless the readable records already settle it: a record inside the window
for `record_exists` / `record_absent`, a window violation, a count already too high, a
violating field. So nothing is upgraded and a `contradicted` that was read is not lost.

Bounded reads (AA-035). No read asks for a whole collection if the source can be asked less.

  * The task's own records are read grant by grant (`stamped_grant_id`), as before.
  * The other-grant check (rule 11) and the read for a criterion that is not bound to a grant
    use the narrowest filter the source declares (`pushdown`) that follows from the criterion's
    selector: every `match` entry on a string field the source filters on. The rest of the
    selector is applied here, and a returned record that does not pass the pushed-down filter
    makes the read unusable (`source_filter_violated`).
  * The other-grant check is an existence check, so it accepts a snapshot that moves between
    pages (`consistency: monotone`, see http_source.py).
  * If the matching records are more than one read may hold (`over_budget`), the check is made
    on the matching records changed since the task could first have written (the earlier of the
    window start and the earliest `not_before` of the task's grants), and the scope says
    `other_grant_check=limited to records changed since ..`.
  * If that is over budget too, the check is not made. A result that the check could only have
    made worse than `contradicted` stays `contradicted` and its scope says
    `other_grant_check=not performed`; a result that was about to be `verified` is
    `not_establishable` (`other_grant_check_incomplete`), as it is when the read fails for any
    other reason. Nothing is upgraded.

Excessive grant trees (AA-035). When the task has more grants than the engine follows
(`max_grant_tree`), or the grant list itself is too large to read, bound criteria are evaluated
against the records the system of record stamped with this task (`stamped_task_id`), read with
the same narrow filters, instead of grant by grant. The task stamp is written by the system of
record from the same validated caller context as the grant stamp (the enforcement point takes
both from the authorization server's introspection of the token), so it is as trustworthy as
the grant stamp is. With the tree known, a record of the task under a grant outside the tree is
still `task_record_under_unknown_grant`. With the tree unknown nothing is `verified`: a result
that would be is `not_establishable` (`grants_not_established`); `contradicted` and
`stale_inapplicable` results stand."""
from __future__ import annotations

import dataclasses
import datetime as dt
from dataclasses import dataclass
from typing import Any, Mapping

import aa_contracts as aa

from . import reason_codes as rc
from .collect import (FAIL_ERROR, FAIL_INCOMPLETE, FAIL_MALFORMED, FAIL_TIMEOUT, FAIL_TRUNCATED, Collected,
                      Collector, Unreadable, primary_key)
from .compare import NUMBER, STRING, kind_of, selected, show, typed_equal
from .sources import (CAP_MONOTONE, CAP_UPDATED_AFTER, STAMP_FIELD, TASK_STAMP_FIELD, CollectionSchema, capabilities,
                      schema_of)

K = aa.CriterionKind
_FAILURE_REASON = {FAIL_ERROR: rc.SOURCE_FETCH_FAILED, FAIL_INCOMPLETE: rc.SOURCE_INCOMPLETE,
                   FAIL_MALFORMED: rc.SOURCE_MALFORMED, FAIL_TIMEOUT: rc.SOURCE_TIMEOUT,
                   FAIL_TRUNCATED: rc.SOURCE_TRUNCATED}
_FIELD_KINDS = (K.FIELD_EQUALS, K.FIELD_IN_RANGE, K.FIELD_IN_SET)
_MAX_OBSERVED_VALUES = 5

#: how a bound criterion finds the task's records
BIND_GRANTS = "grants"            # grant by grant, from the tree the authorization server listed
BIND_TASK_STAMP = "task_stamp"    # by the system of record's task stamp (grant tree excessive or too large to read)
BIND_NONE = "none"                # the grants are not established: nothing bound is concluded

LIMIT_CHECK_WINDOWED = ("For at least one criterion the check for matching records outside the task's grants "
                        "covered only records changed since the task could first have written; older matching "
                        "records were more than one read may hold and were not examined.")
LIMIT_CHECK_SKIPPED = ("For at least one criterion the check for matching records outside the task's grants was "
                       "not performed: the matching records were more than one read may hold.")
LIMIT_DECIDED_ONLY = ("For at least one criterion the matching records were more than one read may hold; only the "
                      "records named by this task's allowed writes in the decision log were read, and nothing but "
                      "a contradiction was concluded from them.")
#: the most records read one by one for that
_MAX_DECIDED_READS = 50
LIMIT_TASK_STAMP = ("The task's grant tree is larger than the verifier follows grant by grant, or could not be "
                    "read for its size; bound criteria were evaluated against the records the system of record "
                    "stamped with this task.")


@dataclass(frozen=True)
class OutcomeEnv:
    sources: Mapping[str, Any]
    collector: Collector
    grant_ids: tuple[str, ...]                 # this task's grants, sorted
    started_at: dt.datetime | None             # None: the window is invalid
    completed_at: dt.datetime | None
    latest_allowed_at: dt.datetime | None      # latest allowed decision for the task, if any
    task_id: str = ""
    grants_established: bool = True            # False: the verifier's own grant read is not usable
    grants_evidence_id: str | None = None      # the EvidenceItem of that read
    grants_problem: str | None = None
    #: (grant_id, resource) of every allowed write decision under a task grant (rule 8)
    decided_creates: tuple[tuple[str, Mapping[str, Any]], ...] = ()
    primary_keys: Mapping[str, str] = dataclasses.field(default_factory=dict)
    binding: str = BIND_GRANTS
    #: earliest not_before among the task's grants (authorization server), if the tree is known
    earliest_grant_at: dt.datetime | None = None
    max_grant_tree: int = 0
    #: limit statements the evaluation adds (a list on purpose: filled while criteria are evaluated)
    limits: list = dataclasses.field(default_factory=list)
    grant_set: frozenset = dataclasses.field(default_factory=frozenset)
    #: ids of allowed write decisions that name this task and a grant the authorization server did
    #: not list (AA-042: found through the decision log, which is read by task, not by grant)
    unlisted_allows: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "grant_set", frozenset(self.grant_ids))
        if self.binding == BIND_GRANTS and not self.grants_established:
            object.__setattr__(self, "binding", BIND_NONE)

    @property
    def tree_known(self) -> bool:
        return self.grants_established

    def note(self, statement: str) -> None:
        if statement not in self.limits:
            self.limits.append(statement)

    def since(self) -> str | None:
        """One microsecond before the task could first have written: the earlier of the window
        start and the earliest not_before of its grants."""
        if self.started_at is None:
            return None
        lower = self.started_at if self.earliest_grant_at is None else min(self.started_at, self.earliest_grant_at)
        return aa.format_ts(lower - dt.timedelta(microseconds=1))


def bound_query(collection: str, grant_id: str) -> dict:
    return {"collection": collection, STAMP_FIELD: grant_id}


def wide_query(collection: str) -> dict:
    return {"collection": collection}


def record_time(record: dict) -> dt.datetime | None:
    """`updated_at` if the record has that key, else `created_at`. An unusable value is not
    replaced by the other field."""
    for name in ("updated_at", "created_at"):
        if name in record:
            try:
                return aa.parse_ts(record[name])
            except aa.ContractError:
                return None
    return None


def stamp_violations(got: Collected, grant_id: str) -> int:
    """Records of a grant-filtered read that do not carry that grant's stamp. An unreadable
    record counts if its stamp is readable and is another one."""
    return (sum(1 for r in got.records if type(r.get(STAMP_FIELD)) is not str or r[STAMP_FIELD] != grant_id)
            + sum(1 for u in got.unreadable if u.known(STAMP_FIELD) and u.readable.get(STAMP_FIELD) != grant_id))


def _json(value: Any) -> str:
    return aa.canonical_json(value, allow_fractional=True).decode("utf-8")


def operands(crit: aa.Criterion) -> str:
    """`kind=..; field=..; expected=..` etc.: what the criterion asks, so that a report can be
    compared with the intent it claims to be for (review F-04)."""
    parts = [f"kind={crit.kind.value}"]
    for name in ("field", "expected", "expected_count", "min", "max", "allowed"):
        value = getattr(crit, name)
        if value is not aa.UNSET:
            parts.append(f"{name}={value if name == 'field' else _json(list(value) if name == 'allowed' else value)}")
    match = {} if crit.selector.match is aa.UNSET else crit.selector.match
    parts.append(f"match={_json(match)}")
    return "; ".join(parts)


def _scope(crit: aa.Criterion, env: OutcomeEnv, as_of: str | None, considered: int, notes: tuple = ()) -> str:
    sel = crit.selector
    if not sel.effective_bound_to_grant:
        binding = "not bound to a grant"
    elif env.binding == BIND_TASK_STAMP and env.tree_known:
        binding = (f"bound by the task stamp {TASK_STAMP_FIELD}={env.task_id} (the task has {len(env.grant_ids)} "
                   f"grants, more than the {env.max_grant_tree} the verifier follows grant by grant)")
    elif env.binding == BIND_TASK_STAMP:
        binding = (f"bound by the task stamp {TASK_STAMP_FIELD}={env.task_id} (the task's grant list was too large "
                   f"to read)")
    elif not env.grants_established:
        binding = "bound, the task's grants were not established"
    elif env.grant_ids:
        binding = "bound to grant(s) " + ",".join(env.grant_ids)
    else:
        binding = "bound, the authorization server holds no grant for the task"
    return (f"{operands(crit)}; source={crit.source_id}; collection={sel.collection}; "
            f"grant_binding={binding}; as_of={as_of or 'unknown'}; records_considered={considered}"
            + "".join(f"; {n}" for n in notes))


@dataclass(frozen=True)
class Narrow:
    """The read behind an other-grant check, an unbound criterion or a task-stamp evaluation."""
    got: Collected                     # the read that is used, or the one that failed last
    where: Mapping[str, str]           # the selector entries the source filtered on
    since: str | None = None           # set when only records changed since then were read
    skipped: bool = False              # every tier was over budget: there is no read to use

    @property
    def violations(self) -> int:
        """Records the source returned although they do not pass the filter it was given."""
        return (sum(1 for r in self.got.records
                    if not all(type(r.get(k)) is str and r[k] == v for k, v in self.where.items()))
                + sum(1 for u in self.got.unreadable
                      if any(u.known(k) and u.readable.get(k) != v for k, v in self.where.items())))


def pushdown_for(source: Any, schema: CollectionSchema, collection: str, match: Mapping[str, Any]
                 ) -> tuple[dict[str, str], frozenset[str]]:
    """-> (selector entries the source can filter on exactly, the source's declared capabilities).
    Only a non-empty string on a field declared to hold strings only is pushed down: there the
    source's string equality is the verifier's typed equality."""
    caps = capabilities(source, collection)
    where = {k: v for k, v in sorted(match.items())
             if k in caps and k not in (CAP_UPDATED_AFTER, CAP_MONOTONE) and type(v) is str and v
             and tuple(schema.fields.get(k, ())) == (STRING,)}
    return where, caps


def narrow_read(crit: aa.Criterion, env: OutcomeEnv, source: Any, schema: CollectionSchema, match: Mapping[str, Any],
                *, existence: bool) -> Narrow:
    """The narrowest read for the criterion's selector. `existence`: the read only decides whether
    some record exists, so a snapshot that moves between pages is acceptable and, if the read is
    over budget, it is repeated for the records changed since the task could first have written."""
    collection = crit.selector.collection
    where, caps = pushdown_for(source, schema, collection, match)
    query: dict[str, Any] = wide_query(collection)
    if where:
        query["where"] = dict(where)
    if existence and CAP_MONOTONE in caps:
        query["consistency"] = CAP_MONOTONE
    got = env.collector.fetch(crit.source_id, query)
    if got.ok or not got.over_budget:
        return Narrow(got, where)
    since = env.since()
    if not existence or CAP_UPDATED_AFTER not in caps or since is None:
        return Narrow(got, where, skipped=True)
    second = env.collector.fetch(crit.source_id, dict(query, **{CAP_UPDATED_AFTER: since}))
    return Narrow(second, where, since=since, skipped=not second.ok and second.over_budget)


def classify(record: dict, env: OutcomeEnv) -> str:
    """own | other | unstamped | stray (of this task under a grant the authorization server did
    not list) | inconsistent (the grant stamp is the task's, the task stamp is not)."""
    stamp = record.get(STAMP_FIELD)
    if type(stamp) is not str:
        return "unstamped"
    of_task = kind_of(record.get(TASK_STAMP_FIELD)) == STRING and record[TASK_STAMP_FIELD] == env.task_id
    listed = stamp in env.grant_set
    if env.binding == BIND_TASK_STAMP:
        if not env.tree_known:
            return "own" if of_task else "other"
        if of_task:
            return "own" if listed else "stray"
        return "inconsistent" if listed else "other"
    if listed:
        return "own"
    return "stray" if of_task else "other"


def classify_unreadable(u: Unreadable, env: OutcomeEnv) -> str | None:
    """`classify` for a record that is only partly readable; None if its stamps do not say."""
    if not u.known(STAMP_FIELD):
        return None
    stamp = u.readable.get(STAMP_FIELD)
    if type(stamp) is not str:
        return "unstamped"
    if u.known(TASK_STAMP_FIELD):
        return classify(dict(u.readable), env)
    if env.binding == BIND_TASK_STAMP:
        return None
    return "own" if stamp in env.grant_set else None


def selector_problem(crit: aa.Criterion, schema: CollectionSchema) -> dict | None:
    """Why the criterion can never be satisfied by a record of this collection, or None."""
    match = {} if crit.selector.match is aa.UNSET else crit.selector.match
    unknown = sorted(k for k in match if k not in schema.fields)
    if unknown:
        return {"unknown_selector_fields": unknown[:5], "declared_fields": sorted(schema.fields)}
    wrong = sorted(k for k, v in match.items() if kind_of(v) not in schema.fields[k])
    if wrong:
        return {"selector_values_of_impossible_type": {k: {"given": kind_of(match[k]),
                                                           "field_holds": list(schema.fields[k])} for k in wrong[:5]}}
    if crit.kind not in _FIELD_KINDS:
        return None
    name = crit.field
    if name not in schema.fields:
        return {"unknown_field": name, "declared_fields": sorted(schema.fields)}
    holds = schema.fields[name]
    if crit.kind is K.FIELD_EQUALS and kind_of(crit.expected) not in holds:
        return {"expected_of_impossible_type": {"field": name, "given": kind_of(crit.expected), "field_holds": list(holds)}}
    if crit.kind is K.FIELD_IN_SET and not any(kind_of(a) in holds for a in crit.allowed):
        return {"allowed_of_impossible_type": {"field": name, "field_holds": list(holds)}}
    if crit.kind is K.FIELD_IN_RANGE and NUMBER not in holds:
        return {"range_on_non_numeric_field": {"field": name, "field_holds": list(holds)}}
    return None


def evaluate_criterion(crit: aa.Criterion, env: OutcomeEnv) -> aa.CriterionResult:
    got = _evaluate(crit, env)
    if crit.selector.effective_bound_to_grant and env.binding == BIND_TASK_STAMP and not env.tree_known \
            and got.status.value == rc.VERIFIED:
        # the grant list was too large to read: nothing is verified without it (never an upgrade)
        return aa.CriterionResult(criterion_id=got.criterion_id, status=rc.NOT_ESTABLISHABLE,
                                  reason_code=rc.GRANTS_NOT_ESTABLISHED, scope=got.scope,
                                  evidence_ids=list(got.evidence_ids),
                                  observed={"problem": (env.grants_problem or "")[:300],
                                            "by_task_stamp_alone": got.reason_code})
    return got


def _evaluate(crit: aa.Criterion, env: OutcomeEnv) -> aa.CriterionResult:
    evidence: list[str] = []
    state: dict[str, Any] = {"as_of": None, "considered": 0, "notes": []}

    def result(reason: str, observed: Any = aa.UNSET) -> aa.CriterionResult:
        return aa.CriterionResult(criterion_id=crit.criterion_id, status=rc.OUTCOME_REASON_STATUS[reason],
                                  reason_code=reason,
                                  scope=_scope(crit, env, state["as_of"], state["considered"], tuple(state["notes"])),
                                  evidence_ids=list(evidence), observed=observed)

    sel = crit.selector
    bound = sel.effective_bound_to_grant
    match = {} if sel.match is aa.UNSET else sel.match

    # 1-4: things that make a read pointless
    if env.started_at is None or env.completed_at is None:
        return result(rc.INVALID_TASK_WINDOW)
    source = env.sources.get(crit.source_id)
    if source is None:
        return result(rc.UNKNOWN_SOURCE)
    if source.source_class is not aa.EvidenceSourceClass.SYSTEM_OF_RECORD:
        return result(rc.SOURCE_CLASS_NOT_SYSTEM_OF_RECORD)
    schema = schema_of(source, sel.collection)
    if schema is None:
        return result(rc.COLLECTION_FIELDS_NOT_DECLARED, {"collection": sel.collection})
    problem = selector_problem(crit, schema)
    if problem is not None:
        return result(rc.CRITERION_UNSATISFIABLE_SELECTOR, problem)
    by_task = bound and env.binding == BIND_TASK_STAMP
    if bound and env.binding == BIND_NONE:
        if env.grants_evidence_id is not None:
            evidence.append(env.grants_evidence_id)
        return result(rc.GRANTS_NOT_ESTABLISHED, {"problem": (env.grants_problem or "")[:300]})
    if bound and not by_task and not env.grant_ids:
        if env.grants_evidence_id is not None:
            evidence.append(env.grants_evidence_id)
        return result(rc.NO_GRANT_FOR_TASK)

    # 5: primary reads, all of which must be whole
    narrow: Narrow | None = None
    if by_task:
        env.note(LIMIT_TASK_STAMP)
        narrow = narrow_read(crit, env, source, schema, match, existence=True)
        reads = [(None, narrow.got)]
        if narrow.since is not None and narrow.got.ok:
            state["notes"].append(f"records_read=only those changed since {narrow.since} (the matching records "
                                  f"exceed the read budget)")
    elif bound:
        reads = [(g, env.collector.fetch(crit.source_id, bound_query(sel.collection, g))) for g in env.grant_ids]
    else:
        narrow = narrow_read(crit, env, source, schema, match, existence=False)
        reads = [(None, narrow.got)]
    evidence.extend(got.evidence_id for _, got in reads)
    if by_task and narrow.skipped and not narrow.got.ok:
        # R3-06: every tier is over budget. A contradiction can still be read off the records the
        # decision log names; nothing else is concluded from them.
        partial = _decided_contradiction(crit, env, source, schema, match, narrow, evidence, state, result)
        if partial is not None:
            return partial
    for _, got in reads:
        if not got.ok:
            return result(_FAILURE_REASON[got.failure], {"retrieval_error": got.item.retrieval.error})
    state["as_of"] = min((got.as_of for _, got in reads), key=aa.parse_ts)

    # 6: the source must have honoured the filters it was given
    for grant_id, got in reads:
        if grant_id is not None and stamp_violations(got, grant_id):
            return result(rc.SOURCE_FILTER_VIOLATED, {"records_with_other_stamp": stamp_violations(got, grant_id)})
    if narrow is not None and narrow.violations:
        return result(rc.SOURCE_FILTER_VIOLATED, {"records_outside_the_requested_filter": narrow.violations})

    # 7: snapshot freshness
    stale = stale_reason_for(state["as_of"], env)
    if stale is not None:
        return result(stale, {"as_of": state["as_of"]})

    records = [r for _, got in reads for r in got.records]
    quarantined = [u for _, got in reads for u in got.unreadable]
    pk = primary_key(source, sel.collection, env.primary_keys)

    def unreadable(which: list, **more: Any) -> aa.CriterionResult:
        keys = [k for k in (u.key(pk) for u in which) if k is not None]
        return result(rc.RECORD_UNREADABLE, dict({"unreadable_records": len(which),
                                                  "primary_keys": keys[:_MAX_OBSERVED_VALUES]}, **more))

    # AA-042: the decision log, read by task, shows an allowed write of this task under a grant
    # the authorization server did not list: the grant list is not the whole story
    if bound and env.unlisted_allows:
        return result(rc.TASK_RECORD_UNDER_UNKNOWN_GRANT,
                      {"allowed_writes_under_unlisted_grants": list(env.unlisted_allows[:_MAX_OBSERVED_VALUES]),
                       "found_in": "decision log"})

    # 8: the enforcement point's log names a record that these reads do not contain
    missing = missing_decided(env, pk, records, narrow.where if narrow is not None else None,
                              [u.key(pk) for u in quarantined])
    if missing:
        nameless = [u for u in quarantined if u.key(pk) is None]
        if nameless:                                   # one of them may be the record the log names
            return unreadable(nameless, allowed_writes_not_identified=missing[:_MAX_OBSERVED_VALUES])
        return result(rc.SOURCE_CONTRADICTS_DECISION_LOG,
                      {"allowed_creates_not_returned_by_source": missing[:_MAX_OBSERVED_VALUES], "key": pk,
                       "records_returned": len(records)})

    matched = [r for r in records if selected(r, match)]
    if by_task:
        matched = [r for r in matched if classify(r, env) == "own"]
    state["considered"] = len(matched)

    # AA-041: unreadable records that may be among the selected ones. One is left out only if it
    # provably is not: a readable selector field differs, or (task-stamp evaluation) its stamps
    # say it is not this task's. The other-grant check (rule 11) judges the rest of those.
    possible: list[Unreadable] = []
    for u in quarantined:
        if u.selects(match) is False:
            continue
        if by_task and classify_unreadable(u, env) not in (None, "own"):
            continue
        possible.append(u)
    if quarantined:
        state["notes"].append(f"unreadable_records={len(quarantined)} in the reads of the task's records, "
                              f"{len(possible)} of which may be selected")

    # 9-10: place every selected record in the window
    times = [record_time(r) for r in matched]
    if any(t is None for t in times):
        return result(rc.RECORD_TIMESTAMP_MISSING, {"matching_records": len(matched),
                                                    "without_usable_timestamp": sum(t is None for t in times)})
    before = sum(1 for t in times if t < env.started_at)
    after = sum(1 for t in times if t > env.completed_at)
    inside = [r for r, t in zip(matched, times) if env.started_at <= t <= env.completed_at]
    window_observed = {"matching_records": len(matched), "before_window": before, "after_window": after}
    stale_reason = rc.RECORD_PREDATES_TASK_WINDOW if before else rc.RECORD_POSTDATES_TASK_WINDOW
    check = _OtherGrantCheck(crit, env, source, schema, match, bound, evidence, state, result,
                             narrow if by_task else None)

    kind = crit.kind
    if kind in (K.RECORD_EXISTS, K.RECORD_ABSENT):
        # one record inside the window settles it; records outside the window only matter if none is inside
        if inside:
            observed = {"matching_records": len(inside)}
            if kind is K.RECORD_EXISTS:
                # AA-057: about to verify; a record of this task under an unlisted grant stops it
                doubt = check.doubt(len(matched), about_to_verify=True)
                return doubt or result(rc.RECORD_PRESENT, observed)
            return result(rc.RECORD_PRESENT_BUT_MUST_BE_ABSENT, observed)
        if before or after:
            return result(stale_reason, window_observed)
        if possible:
            return unreadable(possible, matching_records=0)
        if kind is K.RECORD_ABSENT:
            doubt = check.doubt(len(matched), about_to_verify=True)
            return doubt or result(rc.RECORD_ABSENT_CONFIRMED, {"matching_records": 0})
        return check.nothing_selected(rc.NO_MATCHING_RECORD)

    # count_equals and field_*: any selected record outside the window makes the answer ambiguous
    if before or after:
        return result(stale_reason, window_observed)

    if kind is K.COUNT_EQUALS:
        observed = {"count": len(matched), "expected_count": crit.expected_count}
        if len(matched) > crit.expected_count:          # more could only make it worse
            return result(rc.COUNT_MISMATCH, observed)
        if possible:
            return unreadable(possible, count=len(matched), expected_count=crit.expected_count)
        doubt = check.doubt(len(matched), about_to_verify=len(matched) == crit.expected_count)
        if doubt is not None:
            return doubt
        return result(rc.COUNT_MATCHES if len(matched) == crit.expected_count else rc.COUNT_MISMATCH, observed)

    if not matched:
        if possible:
            return unreadable(possible, matching_records=0)
        return check.nothing_selected(rc.NO_RECORD_TO_EVALUATE)
    verdict = _field(crit, matched, result)
    if possible and verdict.status.value != rc.CONTRADICTED:      # a violation that was read stands
        return unreadable(possible, matching_records=len(matched))
    if verdict.status.value == rc.VERIFIED:
        # AA-057 (adversarial E2): the other-grant check before a field result verifies. A record
        # that matches the selector and carries this task's stamp under a grant the authorization
        # server did not list (or no stamp at all) may be part of the task's outcome; not verified.
        doubt = check.doubt(len(matched), about_to_verify=True)
        if doubt is not None:
            return doubt
    return verdict


def _decided_contradiction(crit: aa.Criterion, env: OutcomeEnv, source: Any, schema: CollectionSchema,
                           match: Mapping[str, Any], narrow: Narrow, evidence: list, state: dict, result
                           ) -> aa.CriterionResult | None:
    """Task-stamp evaluation with the matching records over the read budget in every tier (R3-06):
    read, one by one, the records this task's allowed writes name in the decision log. If those
    records alone contradict the criterion (a record of this task, inside the window, that must
    not be there, that is one too many, or whose field violates) that is the result: more records
    could only confirm it. Anything else is None, and the caller reports the failed read."""
    collection = crit.selector.collection
    pk = primary_key(source, collection, env.primary_keys)
    caps = capabilities(source, collection)
    if pk is None or pk not in caps or tuple(schema.fields.get(pk, ())) != (STRING,):
        return None
    ids = sorted({res[pk] for _, res in env.decided_creates if type(res.get(pk)) is str and res[pk]
                  and all(res.get(k) is None or (type(res[k]) is str and res[k] == v) for k, v in narrow.where.items())})
    if not ids or len(ids) > _MAX_DECIDED_READS:
        return None
    own: list[dict] = []
    as_ofs: list[str] = []
    for ident in ids:
        query: dict[str, Any] = dict(wide_query(collection), where={pk: ident})
        if CAP_MONOTONE in caps:
            query["consistency"] = CAP_MONOTONE
        got = env.collector.fetch(crit.source_id, query)
        if got.evidence_id not in evidence:
            evidence.append(got.evidence_id)
        if not got.ok or got.unreadable or stale_reason_for(got.as_of, env) is not None \
                or any(type(r.get(pk)) is not str or r[pk] != ident for r in got.records):
            return None
        as_ofs.append(got.as_of)
        own.extend(r for r in got.records if selected(r, match) and classify(r, env) == "own")
    times = [record_time(r) for r in own]
    if not own or any(t is None or not (env.started_at <= t <= env.completed_at) for t in times):
        return None
    kind = crit.kind
    note = (f"records_read=only the {len(ids)} record(s) named by this task's allowed writes in the decision log "
            f"(the matching records exceed the read budget); nothing but a contradiction is concluded from them")
    before = dict(state)
    state.update(as_of=min(as_ofs, key=aa.parse_ts), considered=len(own), notes=state["notes"] + [note])
    found: aa.CriterionResult | None = None
    if kind is K.RECORD_ABSENT:
        found = result(rc.RECORD_PRESENT_BUT_MUST_BE_ABSENT, {"matching_records": len(own)})
    elif kind is K.COUNT_EQUALS:
        if len(own) > crit.expected_count:
            found = result(rc.COUNT_MISMATCH, {"count": len(own), "expected_count": crit.expected_count,
                                               "count_is": "at least"})
    elif kind in _FIELD_KINDS:
        verdict = _field(crit, own, result)
        if verdict.status.value == rc.CONTRADICTED:
            found = verdict
    if found is None:
        state.update(before)
        return None
    env.note(LIMIT_DECIDED_ONLY)
    return found


def stale_reason_for(as_of: str, env: OutcomeEnv) -> str | None:
    at = aa.parse_ts(as_of)
    if env.latest_allowed_at is not None and at < env.latest_allowed_at:
        return rc.SNAPSHOT_PREDATES_TASK_ACTIVITY
    if env.completed_at is not None and at < env.completed_at:
        return rc.SNAPSHOT_PREDATES_COLLECTION
    return None


def missing_decided(env: OutcomeEnv, pk: str | None, records: list[dict],
                    where: Mapping[str, str] | None = None, also_present: Any = ()) -> list[str]:
    """Ids named by an allowed write of the task (`resource[pk]`, a string) that are not among
    `records`. An allow for a create whose write failed carries no id and is not counted.
    `where`: the records were read with this filter, so only writes whose decided resource
    passes it are expected among them (one that does not say is not expected).
    `also_present`: primary keys of records that were returned but cannot be read whole."""
    if pk is None:
        return []
    present = {r.get(pk) for r in records if type(r.get(pk)) is str} | {k for k in also_present if type(k) is str}
    wanted = {res.get(pk) for _, res in env.decided_creates if type(res.get(pk)) is str
              and (where is None or all(type(res.get(k)) is str and res[k] == v for k, v in where.items()))}
    return sorted(wanted - present)


class _OtherGrantCheck:
    """Rule 11: what do the matching records that are NOT among this task's own say?

    Before `record_absent` verifies or `count_equals` settles on a count that is not already too
    high (`doubt`): a matching record that carries no stamp cannot be attributed (review F-09);
    one stamped for this task under a grant the authorization server did not list means the
    grant set is not the whole story (review F-01).
    When nothing was selected (`nothing_selected`): a matching record under another grant is
    someone else's work (stale), an unstamped one cannot be attributed (not establishable).

    The read behind it is bounded (AA-035, see the module docstring)."""

    def __init__(self, crit, env: OutcomeEnv, source, schema, match, bound: bool, evidence: list, state: dict,
                 result, narrow: Narrow | None) -> None:
        self.crit, self.env, self.source, self.schema, self.match = crit, env, source, schema, match
        self.bound, self.evidence, self.state, self.result = bound, evidence, state, result
        self.narrow = narrow

    def _hits(self, selected_count: int) -> tuple[str, Any]:
        """-> ("ok", matching records of the read) | ("skipped", error text) | ("failed", result)"""
        if self.narrow is None:
            self.narrow = narrow_read(self.crit, self.env, self.source, self.schema, self.match, existence=True)
        narrow, got, notes = self.narrow, self.narrow.got, self.state["notes"]
        if got.evidence_id not in self.evidence:
            self.evidence.append(got.evidence_id)
        if not got.ok:
            if narrow.skipped:
                notes.append("other_grant_check=not performed (the matching records exceed the read budget)")
                self.env.note(LIMIT_CHECK_SKIPPED)
                return "skipped", got.item.retrieval.error
            return "failed", self.result(rc.OTHER_GRANT_CHECK_INCOMPLETE,
                                         {"matching_records": selected_count,
                                          "retrieval_error": got.item.retrieval.error})
        if narrow.violations:
            return "failed", self.result(rc.SOURCE_FILTER_VIOLATED,
                                         {"matching_records": selected_count,
                                          "records_outside_the_requested_filter": narrow.violations})
        if narrow.since is not None:
            note = (f"other_grant_check=limited to records changed since {narrow.since} (older matching records "
                    f"exceed the read budget)")
            if note not in notes:
                notes.append(note)
            self.env.note(LIMIT_CHECK_WINDOWED)
        if got.snapshot_moved and "other_grant_read=the source's snapshot moved between pages" not in notes:
            notes.append("other_grant_read=the source's snapshot moved between pages")
        return "ok", [r for r in got.records if selected(r, self.match)]

    def _quarantined(self) -> tuple[int, int, int, list[Unreadable]]:
        """The unreadable records of the check's read, as far as they can matter (AA-041):
        -> (under other grants, unstamped, of this task under unlisted grants, uncertain).
        One whose readable selector fields do not match is left out. One that provably matches is
        counted in its class like a readable record. `uncertain` are those that may match, or
        whose stamps do not say whose they are: nothing can be concluded past them. One that
        only may match and is another task's by its stamps is left out of `doubt` (it cannot be
        this task's) and is uncertain for `nothing_selected` (stale or contradicted?)."""
        other = unstamped = stray = 0
        uncertain: list[Unreadable] = []
        for u in self.narrow.got.unreadable:
            sure = u.selects(self.match)
            if sure is False:
                continue
            cls = classify_unreadable(u, self.env)
            if cls in ("other", "stray", "unstamped") and sure:
                other, unstamped, stray = (other + (cls == "other"), unstamped + (cls == "unstamped"),
                                           stray + (cls == "stray"))
            else:
                uncertain.append(u)
        return other, unstamped, stray, uncertain

    def _unreadable(self, which: list, selected_count: int) -> aa.CriterionResult:
        pk = primary_key(self.source, self.crit.selector.collection, self.env.primary_keys)
        keys = [k for k in (u.key(pk) for u in which) if k is not None]
        return self.result(rc.RECORD_UNREADABLE, {"unreadable_records": len(which),
                                                  "primary_keys": keys[:_MAX_OBSERVED_VALUES],
                                                  "matching_records": selected_count, "read": "other-grant check"})

    def doubt(self, selected_count: int, *, about_to_verify: bool) -> aa.CriterionResult | None:
        if not self.bound:
            return None
        outcome, value = self._hits(selected_count)
        if outcome == "failed":
            return value
        if outcome == "skipped":
            if about_to_verify:
                return self.result(rc.OTHER_GRANT_CHECK_INCOMPLETE, {"matching_records": selected_count,
                                                                     "retrieval_error": value})
            return None                                  # too few already: the check could not make it better
        env, got = self.env, self.narrow.got
        stale = stale_reason_for(got.as_of, env)
        if stale is not None:
            return self.result(stale, {"as_of": got.as_of, "read": "other-grant check"})
        classes = [classify(r, env) for r in value]
        own, unstamped, stray = classes.count("own"), classes.count("unstamped"), classes.count("stray")
        _, more_unstamped, more_stray, uncertain = self._quarantined()
        unstamped, stray = unstamped + more_unstamped, stray + more_stray
        # an unreadable record that may match and is another task's by its stamps changes nothing here
        uncertain = [u for u in uncertain if classify_unreadable(u, env) != "other"]
        observed = {"matching_records": selected_count, "unstamped": unstamped,
                    "of_this_task_under_unlisted_grants": stray}
        if unstamped:
            return self.result(rc.MATCHING_RECORD_UNSTAMPED, observed)
        if stray:
            return self.result(rc.TASK_RECORD_UNDER_UNKNOWN_GRANT, observed)
        if uncertain:
            return self._unreadable(uncertain, selected_count)
        if own != selected_count or classes.count("inconsistent"):
            # this read and the reads of the task's own records disagree about the task's records
            return self.result(rc.SOURCE_FILTER_VIOLATED, dict(observed, in_other_grant_read=own))
        return None

    def nothing_selected(self, otherwise: str) -> aa.CriterionResult:
        if not self.bound:
            return self.result(otherwise, {"matching_records": 0})
        outcome, value = self._hits(0)
        if outcome == "failed":
            return value
        if outcome == "skipped":
            return self.result(otherwise, {"matching_records": 0, "other_grant_check": "not performed"})
        classes = [classify(r, self.env) for r in value]
        own, other = classes.count("own") + classes.count("inconsistent"), classes.count("other") + classes.count("stray")
        unstamped = classes.count("unstamped")
        more_other, more_unstamped, more_stray, uncertain = self._quarantined()
        other, unstamped = other + more_other + more_stray, unstamped + more_unstamped
        observed = {"matching_records": 0, "under_other_grants": other, "unstamped": unstamped}
        if own:
            # this read shows records of the task that the reads of its own records did not return
            return self.result(rc.SOURCE_FILTER_VIOLATED, observed)
        if uncertain:
            return self._unreadable(uncertain, 0)
        if other:
            return self.result(rc.EVIDENCE_BOUND_TO_OTHER_GRANT, observed)
        if unstamped:
            return self.result(rc.MATCHING_RECORD_UNSTAMPED, observed)
        return self.result(otherwise, observed)


def _field(crit: aa.Criterion, matched: list[dict], result) -> aa.CriterionResult:
    """All selected records must satisfy. Precedence over the set: any violating record ->
    contradicted; else any record that cannot be evaluated -> not_establishable; else verified."""
    kind, name = crit.kind, crit.field
    verdicts: list[str] = []
    values: list[Any] = []
    for rec in matched:
        if name not in rec:
            verdicts.append(rc.FIELD_MISSING)
            continue
        value = rec[name]
        values.append(show(value))
        if kind is K.FIELD_EQUALS:
            if typed_equal(value, crit.expected):
                verdicts.append(rc.FIELD_MATCHES)
            elif kind_of(value) != kind_of(crit.expected):
                verdicts.append(rc.FIELD_TYPE_MISMATCH)
            else:
                verdicts.append(rc.FIELD_VALUE_MISMATCH)
        elif kind is K.FIELD_IN_SET:
            if any(typed_equal(value, a) for a in crit.allowed):
                verdicts.append(rc.FIELD_IN_ALLOWED_SET)
            elif kind_of(value) not in {kind_of(a) for a in crit.allowed}:
                verdicts.append(rc.FIELD_TYPE_MISMATCH)
            else:
                verdicts.append(rc.FIELD_NOT_IN_ALLOWED_SET)
        else:  # FIELD_IN_RANGE
            if kind_of(value) != NUMBER:
                verdicts.append(rc.FIELD_NOT_NUMERIC)
            elif (crit.min is not aa.UNSET and value < crit.min) or (crit.max is not aa.UNSET and value > crit.max):
                verdicts.append(rc.FIELD_OUT_OF_RANGE)
            else:
                verdicts.append(rc.FIELD_WITHIN_RANGE)
    observed = {"records_evaluated": len(matched), "values": values[:_MAX_OBSERVED_VALUES],
                "records_satisfying": sum(1 for v in verdicts if rc.OUTCOME_REASON_STATUS[v] == rc.VERIFIED)}
    for wanted in (rc.CONTRADICTED, rc.NOT_ESTABLISHABLE, rc.VERIFIED):
        for v in verdicts:
            if rc.OUTCOME_REASON_STATUS[v] == wanted:
                return result(v, observed)
    raise AssertionError("unreachable: no verdicts for a non-empty record set")
