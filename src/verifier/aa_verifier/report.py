"""The report builder: the only place an AssuranceReport is constructed. It re-checks the
invariants on whatever it is handed and raises instead of emitting a report that overclaims."""
from __future__ import annotations

from typing import Iterable

import aa_contracts as aa

from . import reason_codes as rc
from .limits import FIXED_LIMITS


class ReportInvariantError(Exception):
    """A report that would break a verification invariant was about to be built."""


def build_report(*, task_id: str, intent: aa.TaskIntent, results: Iterable[aa.CriterionResult],
                 evidence: Iterable[aa.EvidenceItem], authorization: aa.AuthorizationSection,
                 protocol: aa.ProtocolSection, claim: aa.ClaimSection, limits: Iterable[str]) -> aa.AssuranceReport:
    """Invariants enforced here, independent of the evaluators:
    - exactly one result per registered criterion, in the registered order;
    - every reason_code is in the vocabulary and belongs to the result's status;
    - every evidence id a result cites is an item collected for this task;
    - a `verified` result cites at least one item, and every item it cites is a complete,
      error-free read of the criterion's own source, of class system_of_record;
    - the fixed limit statements are present.
    There is no overall field to fill in, and none is computed."""
    results = tuple(results)
    limits = tuple(limits)
    if not isinstance(intent, aa.TaskIntent) or intent.task_id != task_id:
        raise ReportInvariantError("the intent does not belong to this task")
    by_id = {}
    for item in evidence:
        if not isinstance(item, aa.EvidenceItem) or item.task_id != task_id:
            raise ReportInvariantError("evidence item is not an EvidenceItem collected for this task")
        by_id[item.evidence_id] = item
    criteria = intent.acceptance_criteria
    if [r.criterion_id for r in results if isinstance(r, aa.CriterionResult)] != [c.criterion_id for c in criteria] \
            or len(results) != len(criteria):
        raise ReportInvariantError("results must be exactly one per registered criterion, in order")
    for crit, res in zip(criteria, results):
        where = f"criterion {crit.criterion_id!r}"
        if rc.OUTCOME_REASON_STATUS.get(res.reason_code) != res.status.value:
            raise ReportInvariantError(f"{where}: reason_code {res.reason_code!r} does not belong to "
                                       f"status {res.status.value!r}")
        for eid in res.evidence_ids:
            if eid not in by_id:
                raise ReportInvariantError(f"{where}: cites evidence {eid!r} that was not collected")
        if res.status is aa.CriterionStatus.VERIFIED:
            if not res.evidence_ids:
                raise ReportInvariantError(f"{where}: verified with no evidence")
            for eid in res.evidence_ids:
                item = by_id[eid]
                if item.retrieval.complete is not True or isinstance(item.retrieval.error, str):
                    raise ReportInvariantError(f"{where}: verified on an incomplete or failed read ({eid})")
                if item.source_class is not aa.EvidenceSourceClass.SYSTEM_OF_RECORD:
                    raise ReportInvariantError(f"{where}: verified on evidence that is not system of record")
                if item.source_id != crit.source_id:
                    raise ReportInvariantError(f"{where}: verified on evidence from another source ({eid})")
    for fixed in FIXED_LIMITS:
        if fixed not in limits:
            raise ReportInvariantError("a fixed limit statement is missing")
    report = aa.AssuranceReport(report_id=aa.new_id("rep"), task_id=task_id, generated_at=aa.utc_now(),
                                authorization=authorization, protocol=protocol,
                                outcome=aa.OutcomeSection(results=list(results)), claim=claim, limits=list(limits))
    aa.validate(report.to_dict(), "AssuranceReport")
    return report
