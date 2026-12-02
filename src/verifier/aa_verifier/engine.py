"""The verification engine: registry + sources + grant source + decision source + caller
context -> one report.

Order of work, which is also the independence argument:
 1. criteria are taken from the registry (never from the context);
 2. the task's grants are read by the engine from the authorization server (never from the
    context); that read is an EvidenceItem of class authorization_server;
 3. the task's decisions are read by the engine from the enforcement point's decision log
    (never from the context), by task id and by every grant id of the tree; those reads are
    EvidenceItems of class enforcement_point (AA-034);
 4. outcome results are computed from the engine's own reads, those grant ids and the window.
    Observations are not passed to that step;
 5. authorization is re-evaluated from the grant tree, the decisions and grant-filtered reads;
 6. protocol is computed from what the verifier's own A2A observer saw (AA-019) of the server
    the REQUESTER registered as the task's worker (AA-046: taken from the registry, never from
    the coordinator or the context; the observer is not run against any other server), and from
    records that worker does not control: the grant tree of step 2 and the authorization
    server's redemption events, the MCP exchange observations the engine reads from the
    enforcement point (AA-020) and the decisions of step 3. Observations in the context are the
    caller's: they are compared with the verifier's own and can only fail a check, never pass one;
 7. the claim is read last, from the task artifact the observer read (from the context's
    observations only if there is no such read), and compared with results that are already final.

Grants that change while the verifier is collecting (AA-042, review R3-01). Steps 3 to 5 make
every decision and record read from the grant tree of step 2. After the last of those reads the
grant tree is read again. If it is the same (no new, changed or revoked grant), the results
stand. If it differs, everything read so far is set aside (the items stay in the evidence) and
steps 3 to 5 are repeated with the tree as just read, up to `EngineConfig.max_grant_rounds`
rounds in all. If the tree still differs after the last round, or cannot be read again, nothing
bound to a grant is concluded: every grant-bound criterion is `not_establishable`
(`grants_changed_during_verification`, or `grants_not_established` if the re-read failed) and so
is the authorization conclusion. One exception, the same as everywhere else in this package:
a contradiction by a record that was read (a field that violates, a record that must be absent,
a count already too high) stands, because more grants can only add records.

A grant tree larger than `EngineConfig.max_grant_tree`, or a grant list too large to read, is
not followed grant by grant: the criteria are then evaluated against the records the system of
record stamped with the task (see outcome.py), and the authorization section says so (AA-035).

Nothing unexpected escapes `verify`: any exception inside it yields a report in which every
criterion, the authorization and the protocol are `not_establishable` (`verifier_internal_error`).
`EngineConfig.strict_errors` re-raises instead, for tests."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable, Mapping

import aa_contracts as aa

from . import reason_codes as rc
from .authorization import (build_authorization, decided_creates, latest_allowed_at, log_consistency, task_decisions,
                            with_findings, with_unreliable)
from .collect import Collector
from .context import VerificationContext
from .decisions import read_decisions
from .grants import GrantView, establish_grants, read_approvals, read_call_events, read_redemptions, tree_changes
from .limits import RESIDUAL_WINDOW_LIMIT, assemble, intent_limit, worker_limit
from .observations import observe_a2a, read_exchanges, read_unattributed
from .outcome import BIND_GRANTS, BIND_NONE, BIND_TASK_STAMP, OutcomeEnv, evaluate_criterion, operands
from .protocol import SCOPE_A2A, SCOPE_NOT_SHOWN, SCOPE_PREFIX, Binding, build_claim, build_protocol
from .registry import IntentRegistry
from .report import build_report

DEFAULT_VERIFIER = {"principal_id": "svc:verifier", "kind": "service"}
#: the M1 enforcement-point actions that change the system of record
M1_WRITE_ACTIONS = frozenset({"po.create", "po.submit", "po.cancel"})
M1_CREATE_ACTIONS = frozenset({"po.create"})


@dataclass(frozen=True)
class EngineConfig:
    """Deployment configuration, never agent input."""
    #: wall-clock limit for one source read; a read that takes longer is a timeout
    fetch_timeout_s: float = 10.0
    #: enforcement-point actions that write. Mandatory: only an allow for one of these can account
    #: for a write or use the call budget, so a read decision never can.
    write_actions: frozenset[str] = M1_WRITE_ACTIONS
    #: the write actions that bring a record into existence; only these account for a record
    create_actions: frozenset[str] = M1_CREATE_ACTIONS
    #: the enforcement point this verifier relies on. No default: without it the authorization
    #: conclusion is not_establishable.
    expected_pep_id: str | None = None
    #: if set, every allow decision must carry this policy_sha256
    expected_policy_sha256: str | None = None
    #: what an allow decision looks like in the enforcement point's log
    allow_stage: str = "policy"
    permit_reason_code: str = "policy.permit"
    #: fields a create decision without a record id is joined to a record on (all of them)
    field_join_keys: tuple[str, ...] = ("vendor_id", "currency", "total_minor")
    #: collection -> field that identifies a record, overriding what the source declares
    primary_keys: Mapping[str, str] = field(default_factory=dict)
    #: the largest grant tree the verifier follows grant by grant (one system-of-record read and
    #: one decision-log read per grant and collection). A larger tree is a finding
    #: (`grant_tree_excessive`); the criteria are then evaluated by the task stamp instead.
    max_grant_tree: int = 500
    #: how many times the collection is made at most when the task's grants change while the
    #: verifier is collecting (AA-042); after that nothing bound to a grant is concluded
    max_grant_rounds: int = 3
    #: the A2A version the worker's card must declare (AA-019). The verifier's configuration: a
    #: version named in the caller's context is not used.
    expected_a2a_version: str = "1.0"
    #: the MCP revision every answered exchange of the task must carry (AA-020)
    expected_mcp_version: str = "2026-07-28"
    #: wall-clock limit for the whole A2A observation (a handful of requests, each with its own timeout)
    observer_timeout_s: float = 30.0
    #: how far outside the task window a timestamp the worker reports may lie (clock difference
    #: between the worker and the verifier's caller), AA-046
    timestamp_tolerance_s: float = 5.0
    #: AA-058: the authorization server counts every call the enforcement point allows
    #: (`call_counted` audit events; M1's does). Then the allows under each grant are compared with
    #: the calls it counted for that grant. Off only for a deployment whose authorization server
    #: does not count calls (and for the fake world of the unit tests, which records none).
    authz_counts_calls: bool = True
    #: AA-058: how much earlier than the authorization server's record of its token's redemption an
    #: allow decision may be dated (two clocks: the enforcement point's and the authorization server's)
    authz_clock_tolerance_s: float = 1.0
    #: AA-058: how much earlier than the MCP exchange that names it an allow decision may be dated.
    #: Both are recorded by the enforcement point on one clock, the exchange when the request arrives.
    pep_clock_tolerance_s: float = 0.0
    #: re-raise an unexpected exception instead of reporting verifier_internal_error (tests)
    strict_errors: bool = False

    def __post_init__(self) -> None:
        for name in ("write_actions", "create_actions"):
            value = getattr(self, name)
            if not isinstance(value, frozenset) or not value or not all(isinstance(a, str) and a for a in value):
                raise ValueError(f"{name} must be a non-empty frozenset of action names")
        if not self.create_actions <= self.write_actions:
            raise ValueError("create_actions must be write actions")
        for name in ("expected_pep_id", "expected_policy_sha256"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"{name} must be a non-empty string or None")
        for name in ("expected_a2a_version", "expected_mcp_version"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(self.observer_timeout_s, bool) or not isinstance(self.observer_timeout_s, (int, float)) \
                or self.observer_timeout_s <= 0:
            raise ValueError("observer_timeout_s must be a positive number")
        if isinstance(self.timestamp_tolerance_s, bool) or not isinstance(self.timestamp_tolerance_s, (int, float)) \
                or not 0 <= self.timestamp_tolerance_s <= 3600:
            raise ValueError("timestamp_tolerance_s must be a number from 0 to 3600")
        for name in ("authz_clock_tolerance_s", "pep_clock_tolerance_s"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 3600:
                raise ValueError(f"{name} must be a number from 0 to 3600")
        if type(self.authz_counts_calls) is not bool:
            raise ValueError("authz_counts_calls must be a boolean")
        if not isinstance(self.field_join_keys, tuple) or not all(isinstance(k, str) for k in self.field_join_keys):
            raise ValueError("field_join_keys must be a tuple of field names")
        keys = dict(self.primary_keys)
        if not all(isinstance(k, str) and isinstance(v, str) and v for k, v in keys.items()):
            raise ValueError("primary_keys must map a collection name to a field name")
        object.__setattr__(self, "primary_keys", MappingProxyType(keys))
        if isinstance(self.fetch_timeout_s, bool) or not isinstance(self.fetch_timeout_s, (int, float)) \
                or self.fetch_timeout_s <= 0:
            raise ValueError("fetch_timeout_s must be a positive number")
        if type(self.max_grant_tree) is not int or self.max_grant_tree < 1:
            raise ValueError("max_grant_tree must be a positive integer")
        if type(self.max_grant_rounds) is not int or not 1 <= self.max_grant_rounds <= 10:
            raise ValueError("max_grant_rounds must be an integer from 1 to 10")


@dataclass(frozen=True)
class VerificationResult:
    report: aa.AssuranceReport
    #: every EvidenceItem the engine collected, including failed reads and the grant read
    evidence: tuple[aa.EvidenceItem, ...]
    #: evidence_id -> {"as_of", "snapshot_version", "failure"}; not part of the v0.1 contract
    evidence_meta: dict[str, dict[str, Any]]
    #: what the verifier's own A2A observer recorded (source class observed_by_verifier), AA-019.
    #: The MCP exchange observations are records of an evidence item of the exchange source.
    observations: tuple[aa.ExecutionObservation, ...] = ()


class VerificationEngine:
    def __init__(self, registry: IntentRegistry, sources: Iterable[Any], *, grant_source: Any = None,
                 decision_sources: Iterable[Any] = (), verifier: aa.Principal | None = None,
                 config: EngineConfig | None = None, a2a_observer: Any = None, exchange_source: Any = None) -> None:
        """`decision_sources`: exactly one DecisionSource per expected enforcement point id. M1
        has one expected enforcement point (`EngineConfig.expected_pep_id`), so at most one
        source, and its `pep_id` must be that id. With none, or with no expected enforcement
        point, the authorization conclusion is `not_establishable`.

        `a2a_observer` (AA-019): the verifier's own view of the A2A task, an object with
        `observe(task_id)` and `base_url` (`A2AObserver`). It is run for a task only if the
        requester registered exactly that URL as the task's worker (`IntentRegistry.register(intent,
        expected_worker=...)`, AA-046); for any other task nothing is observed. `exchange_source` (AA-020): the enforcement point's MCP
        exchange observations (`HttpObservationSource`), of class enforcement_point and of the
        expected enforcement point. Without either, the protocol conclusion is `not_establishable`."""
        if not isinstance(registry, IntentRegistry):
            raise TypeError("registry must be an IntentRegistry")
        self._registry = registry
        self._sources: dict[str, Any] = {}
        for src in sources:
            self._add(src, "an evidence source")
        self._grant_source_id: str | None = None
        if grant_source is not None:
            if getattr(grant_source, "source_class", None) is not aa.EvidenceSourceClass.AUTHORIZATION_SERVER:
                raise ValueError("the grant source must be of class authorization_server")
            self._add(grant_source, "the grant source")
            self._grant_source_id = grant_source.source_id
        self._verifier = verifier if verifier is not None else aa.Principal.from_dict(DEFAULT_VERIFIER)
        self._config = config if config is not None else EngineConfig()
        if not isinstance(self._config, EngineConfig):
            raise TypeError("config must be an EngineConfig")
        self._decision_source: Any = None
        by_pep: dict[str, Any] = {}
        for src in decision_sources:
            if getattr(src, "source_class", None) is not aa.EvidenceSourceClass.ENFORCEMENT_POINT:
                raise ValueError("a decision source must be of class enforcement_point")
            pep_id = getattr(src, "pep_id", None)
            if not isinstance(pep_id, str) or not pep_id:
                raise ValueError("a decision source needs the pep_id of the enforcement point whose log it reads")
            if pep_id in by_pep:
                raise ValueError(f"more than one decision source for enforcement point {pep_id!r}")
            by_pep[pep_id] = src
        expected = self._config.expected_pep_id
        if by_pep and expected is not None and set(by_pep) != {expected}:
            raise ValueError(f"decision sources are for {sorted(by_pep)}; the expected enforcement point is "
                             f"{expected!r}: exactly one decision source per expected enforcement point")
        if len(by_pep) > 1:
            raise ValueError("more than one decision source and no expected enforcement point to choose by")
        for src in by_pep.values():
            self._add(src, "a decision source")
            self._decision_source = src
        if a2a_observer is not None and not callable(getattr(a2a_observer, "observe", None)):
            raise ValueError("the A2A observer needs an observe(task_id) method")
        self._a2a_observer = a2a_observer
        self._exchange_source: Any = None
        if exchange_source is not None:
            if getattr(exchange_source, "source_class", None) is not aa.EvidenceSourceClass.ENFORCEMENT_POINT:
                raise ValueError("the exchange source must be of class enforcement_point")
            pep_id = getattr(exchange_source, "pep_id", None)
            if not isinstance(pep_id, str) or not pep_id:
                raise ValueError("the exchange source needs the pep_id of the enforcement point whose exchanges it reads")
            if expected is not None and pep_id != expected:
                raise ValueError(f"the exchange source is for {pep_id!r}; the expected enforcement point is {expected!r}")
            self._add(exchange_source, "the exchange source")
            self._exchange_source = exchange_source

    def _add(self, src: Any, what: str) -> None:
        sid = getattr(src, "source_id", None)
        if not isinstance(sid, str) or not sid or not callable(getattr(src, "fetch", None)):
            raise ValueError(f"{what} needs a source_id and a fetch method")
        if not isinstance(getattr(src, "source_class", None), aa.EvidenceSourceClass):
            raise ValueError(f"source {sid!r}: source_class must be an aa_contracts.EvidenceSourceClass")
        if sid in self._sources:
            raise ValueError(f"duplicate source_id {sid!r}")
        self._sources[sid] = src

    def verify(self, context: VerificationContext) -> VerificationResult:
        if not isinstance(context, VerificationContext):
            raise TypeError("verify() takes a VerificationContext")
        intent = self._registry.get(context.task_id)               # raises RegistryError if not registered
        intent_sha = self._registry.sha256(context.task_id)
        collector = Collector(context.task_id, self._verifier, self._sources, self._config.fetch_timeout_s,
                              self._config.primary_keys)
        try:
            return self._verify(context, intent, intent_sha, collector)
        except Exception as exc:                                   # noqa: BLE001  the last-resort guard
            if self._config.strict_errors:
                raise
            return self._internal_error(context, intent, intent_sha, collector, exc)

    # ------------------------------------------------------------------ the normal path
    def _verify(self, context: VerificationContext, intent: aa.TaskIntent, intent_sha: str,
                collector: Collector) -> VerificationResult:
        task_id = context.task_id
        started, completed = aa.parse_ts(context.started_at), aa.parse_ts(context.completed_at)
        window_ok = started <= completed
        when = completed if window_ok else None
        view = establish_grants(task_id, self._grant_source_id, collector, when)
        rounds, unsettled = 1, None                    # unsettled: (reason code, what to say) or None
        while True:
            dview, env, results, authorization, az_limits = self._collect(
                context, intent, view, collector, started if window_ok else None, when)
            if not view.established:
                break                                  # nothing bound to a grant was concluded anyway
            # AA-042: every decision and record read is done; is the tree still the one they were made from?
            again = establish_grants(task_id, self._grant_source_id, collector, when, again=True)
            if not again.established:
                unsettled = (rc.GRANTS_NOT_ESTABLISHED,
                             f"the task's grants could not be read again after the record and decision reads "
                             f"({again.problem}); a grant minted while the verifier was collecting cannot be "
                             f"ruled out")
                break
            added, gone, changed = tree_changes(view, again)
            if not (added or gone or changed):
                break
            if rounds >= self._config.max_grant_rounds:
                unsettled = (rc.GRANTS_CHANGED_DURING_VERIFICATION,
                             f"the task's grants still differed after {rounds} round(s) of collection "
                             f"({len(added)} new, {len(changed)} changed, {len(gone)} no longer listed since the "
                             f"last round began)")
                break
            rounds += 1
            view = again
            collector.new_round()
        tree_limits: list[str] = []
        if unsettled is not None:
            code, why = unsettled
            results = tuple(_unsettled(c, r, code, why) for c, r in zip(intent.acceptance_criteria, results))
            authorization = with_unreliable(
                authorization, rc.AZ_GRANTS_NOT_ESTABLISHED if code == rc.GRANTS_NOT_ESTABLISHED
                else rc.AZ_GRANTS_CHANGED_DURING_VERIFICATION, why)
            tree_limits.append("The task's grants changed, or could not be read again, while the verifier was "
                               "collecting; nothing bound to a grant was concluded, except contradictions by "
                               "records that were read.")
        elif rounds > 1:
            tree_limits.append(f"The task's grants changed while the verifier was collecting; the collection was "
                               f"made {rounds} times and every result is from the last one, made with the grant "
                               f"tree as it was read last.")
        # AA-019 / AA-020: the verifier's own observations. Made after every record and decision read,
        # and never handed to the steps above.
        worker = self._registry.expected_worker(task_id)          # the requester's registration, AA-046
        worker_sha = self._registry.expected_worker_sha256(task_id)
        a2a = observe_a2a(self._a2a_observer, task_id, self._config.observer_timeout_s,
                          worker.a2a_url if worker is not None else None)
        xview = read_exchanges(task_id, self._exchange_source, collector, when,
                               since=view.earliest_not_before if view.established else None)
        redemptions, why, redemptions_item = read_redemptions(task_id, self._grant_source_id, collector)
        # AA-058: the decision log against what the enforcement point does not author. Read after
        # every decision read, so every call the log's allows were counted for is in it.
        consistency_limits: list[str] = []
        if dview.configured and view.established:
            events, events_why, _ = read_call_events(task_id, self._grant_source_id, collector)
            found, consistency_limits = log_consistency(
                task_id=task_id, view=view, dview=dview, events=events, events_problem=events_why,
                exchanges=xview.exchanges if xview.configured else (), config=self._config, completed_at=when)
            authorization = with_findings(authorization, found)
        binding = Binding(worker=worker, grants=view,
                          redemptions=None if redemptions is None else tuple(redemptions),
                          redemptions_problem=why, redemptions_evidence_id=redemptions_item,
                          unattributed=read_unattributed(self._exchange_source, collector,
                                                         started if window_ok else None, when),
                          started_at=started if window_ok else None, completed_at=when,
                          tolerance_s=float(self._config.timestamp_tolerance_s),
                          # AA-050: whether every write the system of record holds for the task was joined
                          write_findings=tuple(f.split(":", 1)[0] for f in (authorization.findings or ())))
        protocol, pc_limits = build_protocol(task_id, a2a, xview, dview, context.observations,
                                             expected_a2a_version=self._config.expected_a2a_version,
                                             expected_mcp_version=self._config.expected_mcp_version, binding=binding)
        if worker_sha is not None:
            pc_limits = [worker_limit(worker_sha)] + pc_limits
        claim, claim_limits = build_claim(task_id, a2a, context.observations, results)

        collected = collector.collected
        dynamic = self._dynamic_limits(intent, intent_sha, context, view, collected, window_ok)
        dynamic += [RESIDUAL_WINDOW_LIMIT] + tree_limits + self._log_limits(dview) + list(env.limits) + az_limits \
            + consistency_limits + pc_limits + claim_limits
        # what the caller caused comes last: it must not push the verifier's own statements out of sight
        dynamic += self._caller_limits(context, view) + self._version_limit(context) \
            + self._decision_limits(context, dview, frozenset(view.ids))
        limits = assemble(dynamic)
        return self._result(task_id, intent, results, collected, authorization, protocol, claim, limits,
                            a2a.observations)

    @staticmethod
    def _log_limits(dview) -> list[str]:
        if dview.configured and dview.by_grant_skipped:
            return ["The decision log was asked for this task's decisions by task id only, not grant by grant: "
                    "the task's grant tree is unknown or larger than the verifier follows."]
        return []

    def _collect(self, context: VerificationContext, intent: aa.TaskIntent, view: GrantView, collector: Collector,
                 started, completed):
        """Steps 3 to 5 for one reading of the grant tree: the decision log, the criteria, the
        authorization section. -> (decision view, outcome environment, results, section, limits)"""
        task_id = context.task_id
        grant_ids = view.ids if view.established else ()
        excessive = view.established and len(grant_ids) > self._config.max_grant_tree
        if view.established and not excessive:
            binding = BIND_GRANTS
        elif excessive or view.over_budget:
            binding = BIND_TASK_STAMP                  # AA-035: too many grants to follow one by one
        else:
            binding = BIND_NONE
        dview = read_decisions(task_id, self._decision_source, collector, completed,
                               grant_ids, by_grant=binding == BIND_GRANTS)
        decisions = dview.decisions
        mine = task_decisions(task_id, grant_ids, decisions)
        listed = frozenset(grant_ids)
        # AA-042, independent of the grant list: the log is read by task. An allowed write that
        # names this task and a grant outside the tree means the tree is not the whole story.
        unlisted = tuple(d.decision_id for d in mine
                         if view.established and d.decision is aa.Decision.ALLOW and d.task_id == task_id
                         and d.action in self._config.write_actions
                         and not (type(d.grant_id) is str and d.grant_id in listed))
        env = OutcomeEnv(sources=self._sources, collector=collector, grant_ids=grant_ids,
                         started_at=started, completed_at=completed,
                         latest_allowed_at=latest_allowed_at(mine), task_id=task_id,
                         grants_established=view.established, grants_evidence_id=view.evidence_id,
                         grants_problem=view.problem,
                         decided_creates=decided_creates(mine, grant_ids, self._config.write_actions,
                                                         task_id if binding == BIND_TASK_STAMP else None),
                         primary_keys=self._config.primary_keys, binding=binding,
                         earliest_grant_at=view.earliest_not_before, max_grant_tree=self._config.max_grant_tree,
                         unlisted_allows=unlisted)

        results = tuple(evaluate_criterion(c, env) for c in intent.acceptance_criteria)
        authorization, az_limits = build_authorization(
            task_id=task_id, intent=intent, view=view, dview=dview, env=env,
            config=self._config, approvals=lambda: read_approvals(task_id, self._grant_source_id, collector))
        return dview, env, results, authorization, az_limits

    def _result(self, task_id, intent, results, collected, authorization, protocol, claim, limits,
                observations=()) -> VerificationResult:
        evidence = tuple(c.item for c in collected)
        report = build_report(task_id=task_id, intent=intent, results=results, evidence=evidence,
                              authorization=authorization, protocol=protocol, claim=claim, limits=limits)
        meta = {c.evidence_id: {"as_of": c.as_of, "snapshot_version": c.snapshot_version, "failure": c.failure,
                                "over_budget": c.over_budget, "snapshot_moved": c.snapshot_moved,
                                "unreadable_records": len(c.unreadable)}
                for c in collected}
        return VerificationResult(report=report, evidence=evidence, evidence_meta=meta,
                                  observations=tuple(observations))

    def _dynamic_limits(self, intent, intent_sha, context, view, collected, window_ok) -> list[str]:
        out: list[str] = [intent_limit(intent_sha)]
        named = sorted({c.source_id for c in intent.acceptance_criteria})
        out.append("Sources named by the criteria: " + ", ".join(named) + ".")
        for sid in named:
            if sid not in self._sources:
                out.append(f"Source {sid} is not registered with the verifier; nothing was read from it.")
        failed: dict[str, int] = {}
        too_large: dict[str, int] = {}
        unreadable: dict[str, set] = {}
        for c in collected:
            sid = c.item.source_id
            if not c.ok and c.over_budget:             # nothing failed: the answer is larger than one read may be
                too_large[sid] = too_large.get(sid, 0) + 1
            elif not c.ok:
                failed[sid] = failed.get(sid, 0) + 1
            for u in c.unreadable:
                # one record is often returned by several reads: counted once if it can be told apart
                unreadable.setdefault(sid, set()).add(aa.canonical_json([u.position if not u.readable else None,
                                                                         dict(u.readable)], allow_fractional=True))
        for sid in sorted(failed):
            out.append(f"Source {sid} was unavailable or incomplete for {failed[sid]} read(s); "
                       f"nothing was concluded from those reads.")
        for sid in sorted(too_large):
            out.append(f"Source {sid} was not down: {too_large[sid]} read(s) would have held more than one read "
                       f"may hold and were given up; what that changed is stated per criterion and below.")
        for sid in sorted(unreadable):
            out.append(f"The verifier could not read {len(unreadable[sid])} record(s) of source {sid} whole (not "
                       f"canonical JSON, for example a string that is not valid Unicode); each was left out only "
                       f"where it provably is not among the records a criterion selects, and is kept in the "
                       f"evidence as a marker.")
        if not window_ok:
            out.append("The task window supplied to the verifier ends before it starts.")
        if not view.established:
            out.append("The task's grants could not be established from the authorization server; nothing "
                       "bound to a grant was concluded.")
        return out

    @staticmethod
    def _caller_limits(context: VerificationContext, view) -> list[str]:
        """Statements about what the caller put in its context. None of it was used."""
        out: list[str] = []
        if view.established and context.grants:
            listed = {g.grant_id for g in context.grants if g.task_id == context.task_id}
            if listed != set(view.ids):
                out.append(f"The caller listed {len(listed)} grant(s) for this task; the authorization server "
                           f"holds {len(view.ids)}. Only the authorization server's list was used.")
        foreign = sum(1 for g in context.grants if g.task_id != context.task_id)
        if foreign:
            out.append(f"{foreign} grant(s) listed by the caller belong to another task and were ignored.")
        stray = sum(1 for o in context.observations if o.task_id != context.task_id)
        if stray:
            out.append(f"{stray} supplied observation(s) belong to another task and were ignored.")
        return out

    def _version_limit(self, context: VerificationContext) -> list[str]:
        named = context.expected_a2a_version
        if named is not None and named != self._config.expected_a2a_version:
            return [f"The caller supplied another expected A2A version than the verifier is configured with "
                    f"({self._config.expected_a2a_version}); the verifier's was used."]
        return []

    @staticmethod
    def _decision_limits(context: VerificationContext, dview, grant_ids: frozenset) -> list[str]:
        """What the caller said about decisions, compared with the log as read. Not used."""
        out: list[str] = []
        if context.decisions:
            mine = [d for d in context.decisions
                    if d.task_id == context.task_id or (type(d.grant_id) is str and d.grant_id in grant_ids)]
            read = {}
            for d in dview.decisions:
                try:
                    read[d.decision_id] = aa.canonical_json(d, allow_fractional=True)
                except aa.ContractError:
                    read[d.decision_id] = None
            unknown = 0
            for d in mine:
                try:
                    body = aa.canonical_json(d, allow_fractional=True)
                except aa.ContractError:
                    body = object()
                if read.get(d.decision_id) != body:
                    unknown += 1
            said = {d.decision_id for d in mine}
            missing = sum(1 for did in read if did not in said)
            if unknown or missing:
                out.append(f"The caller supplied {len(mine)} decision record(s) for this task; they were not used. {unknown} of "
                           f"them are not in the enforcement point's log as the verifier read it, and {missing} "
                           f"decision(s) of that log are not among them.")
        return out

    # ------------------------------------------------------------------ the last-resort path
    def _internal_error(self, context: VerificationContext, intent: aa.TaskIntent, intent_sha: str,
                        collector: Collector, exc: Exception) -> VerificationResult:
        """A report that concludes nothing. Built from the registered intent and constants only, so
        that whatever broke the normal path cannot break this one."""
        name = type(exc).__name__
        task_id = context.task_id
        results = tuple(
            aa.CriterionResult(criterion_id=c.criterion_id, status=rc.NOT_ESTABLISHABLE,
                               reason_code=rc.VERIFIER_INTERNAL_ERROR,
                               scope=f"{operands(c)}; source={c.source_id}; collection={c.selector.collection}; "
                                     f"not evaluated: the verifier failed internally ({name})",
                               evidence_ids=[], observed={"internal_error": name})
            for c in intent.acceptance_criteria)
        authorization = aa.AuthorizationSection(
            conclusion=aa.AuthorizationConclusion.NOT_ESTABLISHABLE,
            scope=f"not evaluated for task {task_id}: the verifier failed internally ({name})",
            decision_ids=[], denied_attempts=0,
            findings=[f"{rc.AZ_VERIFIER_INTERNAL_ERROR}: {name} inside the verifier; nothing was concluded"])
        protocol = aa.ProtocolSection(conclusion="not_establishable", checks=[
            aa.ProtocolCheck(check=check, result="not_checked", detail=f"the verifier failed internally ({name})")
            for check in rc.ALL_PROTOCOL_CHECKS])
        claim = aa.ClaimSection(claimed_state=None, claim_consistent_with_outcome="not_comparable")
        limits = assemble([intent_limit(intent_sha),
                           f"The verifier failed internally ({name}); every result is not_establishable and "
                           f"nothing was concluded. Evidence read before the failure is kept.",
                           f"{SCOPE_PREFIX}no protocol check was made, because the verifier failed internally. "
                           f"{SCOPE_A2A}. Nothing here is corroborated by records the worker does not control. "
                           f"{SCOPE_NOT_SHOWN}."])
        try:
            collected = collector.collected
        except Exception:                                          # noqa: BLE001
            collected = ()
        return self._result(task_id, intent, results, collected, authorization, protocol, claim, limits)


def _unsettled(crit: aa.Criterion, got: aa.CriterionResult, reason: str, why: str) -> aa.CriterionResult:
    """The result of a grant-bound criterion when the grant tree did not settle (AA-042): nothing
    is concluded, except a contradiction by a record that was read, which more grants (more
    records) could only confirm. An unbound criterion does not depend on the tree."""
    if not crit.selector.effective_bound_to_grant:
        return got
    note = "grant_tree=not settled while the verifier was collecting"
    if got.status.value == rc.CONTRADICTED:
        observed = got.observed if isinstance(got.observed, dict) else {}
        too_many = got.reason_code == rc.COUNT_MISMATCH and type(observed.get("count")) is int \
            and type(observed.get("expected_count")) is int and observed["count"] > observed["expected_count"]
        if got.reason_code in rc.MONOTONE_CONTRADICTIONS or too_many:
            return aa.CriterionResult(criterion_id=got.criterion_id, status=got.status, reason_code=got.reason_code,
                                      scope=f"{got.scope}; {note}; a contradiction by a record that was read stands",
                                      evidence_ids=list(got.evidence_ids), observed=got.observed)
    return aa.CriterionResult(criterion_id=got.criterion_id, status=rc.NOT_ESTABLISHABLE, reason_code=reason,
                              scope=f"{got.scope}; {note}", evidence_ids=list(got.evidence_ids),
                              observed={"problem": why[:300], "with_the_tree_of_the_last_round": got.reason_code})
