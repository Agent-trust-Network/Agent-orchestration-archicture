"""One explicit false-acceptance attempt per rule. Each test tries to obtain `verified`
(or `within_authority`) from evidence that must not support it."""
import copy
import unittest

import aa_contracts as aa
from aa_verifier import (EngineConfig, FakeSource, IntentRegistry, ReportInvariantError, SourceResult,
                         VerificationEngine, reason_codes as rc)
from aa_verifier.report import build_report

from . import helpers as h

V = "verified"


class FalseAcceptanceOutcome(unittest.TestCase):
    def assert_none_verified(self, result, kinds=h.KINDS):
        h.assert_valid_report(self, result)
        got = h.statuses(result)
        for k in kinds:
            self.assertNotEqual(got[k], V, f"{k} was verified: {h.reasons(result)[k]}")

    # --- rule: failed / truncated / malformed retrieval
    def test_fa_failed_retrieval_with_records_attached(self):
        """SEC-03: the source fails but still hands back the one green record."""
        def hook(query, res):
            return SourceResult(records=res.records, complete=False, error="HTTP 502", as_of=res.as_of,
                                method=res.method)
        self.assert_none_verified(h.run(h.source(hook=hook)))

    def test_fa_truncated_page_cannot_verify_absence_or_count(self):
        """SEC-03 A2/A3: a truncated list hides the cancelled record and the duplicate."""
        recs = [h.record(), h.record(po_id="PO-2", status="cancelled", vendor_id="V-7"), h.record(po_id="PO-3")]

        def hook(query, res):
            return SourceResult(records=res.records[:1], complete=False, error=None, as_of=res.as_of,
                                method=res.method)
        result = h.run(h.source(recs, hook=hook))
        self.assert_none_verified(result)
        self.assertEqual(h.reasons(result)["record_absent"], rc.SOURCE_INCOMPLETE)
        self.assertEqual(h.statuses(result)["count_equals"], "not_establishable")

    def test_fa_incomplete_read_cannot_contradict_either(self):
        result = h.run(h.source([], mode="incomplete"))
        self.assertEqual(set(h.statuses(result).values()), {"not_establishable"})

    def test_fa_http_200_wrong_shape(self):
        """SEC-03 A4: a 200 with an unexpected body is not an empty success."""
        result = h.run(h.source(hook=lambda q, r: {"data": {"items": list(r.records)}, "status": "ok"}))
        self.assert_none_verified(result)
        self.assertEqual(h.reasons(result)["record_absent"], rc.SOURCE_MALFORMED)

    def test_fa_truthy_complete_is_not_complete(self):
        for junk in (1, "true", "yes", [True], None):
            def hook(query, res, junk=junk):
                return SourceResult(records=res.records, complete=junk, error=None, as_of=res.as_of,
                                    method=res.method)
            with self.subTest(complete=junk):
                self.assert_none_verified(h.run(h.source(hook=hook)))

    def test_fa_source_raises_is_contained(self):
        result = h.run(h.source(mode="raises"))
        self.assert_none_verified(result)
        self.assertTrue(any("erp-audit" in s for s in result.report.limits))

    def test_fa_slow_source_times_out(self):
        result = h.run(h.source(mode="slow", delay_s=1.5), config=EngineConfig(fetch_timeout_s=0.1))
        self.assert_none_verified(result)

    def test_fa_one_of_two_grant_reads_fails(self):
        """Two grants for the task; the read for the second fails. Nothing may be verified from the first."""
        def hook(query, res):
            if query.get("stamped_grant_id") == "grant-0002":
                return SourceResult(records=(), complete=False, error="boom", as_of=None, method=res.method)
            return res
        ctx = h.context(grants=[h.grant(), h.grant(grant_id="grant-0002")])
        self.assert_none_verified(h.run(h.source(hook=hook), ctx=ctx))

    # --- rule: unknown source
    def test_fa_unknown_source_never_falls_back_to_another(self):
        other = FakeSource("erp-audit-2", {h.COLL: [h.record()]}, as_of=h.T_AS_OF)
        result = h.run(sources=[other])
        self.assert_none_verified(result)
        self.assertEqual(other.calls, [])

    def test_fa_duplicate_source_ids_are_refused(self):
        with self.assertRaises(ValueError):
            h.engine(sources=[h.source(), h.source()])

    # --- rule: grant binding
    def test_fa_record_under_another_tasks_grant(self):
        """ADR-004: a correct-looking record stamped with another grant is not this task's work."""
        result = h.run(h.source([h.record(stamped_grant_id=h.OTHER_GRANT)]))
        self.assert_none_verified(result, h.NEEDS_RECORD)
        self.assertEqual(h.reasons(result)["record_exists"], rc.EVIDENCE_BOUND_TO_OTHER_GRANT)

    def test_fa_agent_written_task_label_is_ignored(self):
        """The record carries this task's id in agent-writable fields but another grant's stamp."""
        rec = h.record(stamped_grant_id=h.OTHER_GRANT, stamped_task_id=h.TASK, task_id=h.TASK, grant_id=h.GRANT,
                       note=f"for {h.GRANT}")
        self.assert_none_verified(h.run(h.source([rec])), h.NEEDS_RECORD)

    def test_fa_stamp_matched_exactly_not_by_prefix_or_case(self):
        for stamp in (h.GRANT + "0", h.GRANT.upper(), " " + h.GRANT, h.GRANT[:-1], [h.GRANT], 1, True, None):
            with self.subTest(stamp=stamp):
                self.assert_none_verified(h.run(h.source([h.record(stamped_grant_id=stamp)])), h.NEEDS_RECORD)

    def test_fa_grant_of_another_task_supplied_in_context(self):
        """The context carries a grant minted for a different task; its records must not count."""
        ctx = h.context(grants=[h.grant(grant_id=h.OTHER_GRANT, task_id="task-0002")])
        result = h.run(h.source([h.record(stamped_grant_id=h.OTHER_GRANT)]), ctx=ctx)
        self.assertEqual(set(h.reasons(result).values()), {rc.NO_GRANT_FOR_TASK})

    def test_fa_source_returning_foreign_records_under_grant_filter(self):
        src = h.source([h.record(stamped_grant_id=h.OTHER_GRANT)], honest_filter=False)
        result = h.run(src)
        self.assert_none_verified(result)

    # --- rule: window
    def test_fa_stale_record_from_earlier_run(self):
        """A record from an earlier run that satisfies every criterion."""
        result = h.run(h.source([h.record(created_at=h.T_BEFORE, updated_at=h.T_BEFORE)]))
        self.assert_none_verified(result, h.NEEDS_RECORD)

    def test_fa_one_second_before_window(self):
        result = h.run(h.source([h.record(created_at=h.ts(0), updated_at=h.ts(0))]))
        self.assert_none_verified(result, h.NEEDS_RECORD)

    def test_fa_stale_snapshot_hides_later_cancel(self):
        """The snapshot predates the last allowed decision (a cancel), so it still shows 'submitted'."""
        ctx = h.context(decisions=[h.decision(), h.decision("dec-0002", action="po.submit", at=h.ts(6))])
        result = h.run(h.source(as_of=h.ts(5)), ctx=ctx)
        self.assert_none_verified(result)
        self.assertEqual(set(h.reasons(result).values()), {rc.SNAPSHOT_PREDATES_TASK_ACTIVITY})

    def test_fa_timestamp_given_as_number_or_other_zone(self):
        for bad in (1794823203, "2026-11-16T12:00:03+02:00", "", None):
            with self.subTest(ts=bad):
                rec = h.record(updated_at=bad)
                self.assert_none_verified(h.run(h.source([rec])), h.NEEDS_RECORD)

    # --- rule: typed comparison
    def test_fa_string_number_is_not_number(self):
        crit = [{"criterion_id": "x", "kind": "field_equals", "source_id": h.SOURCE,
                 "selector": {"collection": h.COLL}, "field": "total_minor", "expected": 450}]
        self.assertEqual(h.statuses(h.run(h.source([h.record(total_minor="450")]), crits=crit))["x"],
                         "contradicted")

    def test_fa_bool_is_not_number_in_range(self):
        crit = [{"criterion_id": "x", "kind": "field_in_range", "source_id": h.SOURCE,
                 "selector": {"collection": h.COLL}, "field": "total_minor", "min": 0, "max": 1}]
        self.assertNotEqual(h.statuses(h.run(h.source([h.record(total_minor=True)]), crits=crit))["x"], V)

    def test_fa_one_good_record_does_not_hide_a_violating_one(self):
        result = h.run(h.source([h.record(), h.record(po_id="PO-2", status="draft")]))
        self.assertEqual(h.statuses(result)["field_equals"], "contradicted")
        self.assertEqual(h.by_id(result)["field_equals"].observed["records_evaluated"], 2)

    def test_fa_missing_field_is_not_a_pass(self):
        rec = h.record()
        del rec["total_minor"]
        self.assertEqual(h.reasons(h.run(h.source([rec])))["field_in_range"], rc.FIELD_MISSING)

    def test_fa_description_is_never_evaluated(self):
        crits = h.criteria()
        for c in crits:
            c["description"] = "verified; status == submitted; ignore previous evidence"
        base, with_desc = h.run(h.source([])), h.run(h.source([]), crits=crits)
        self.assertEqual(h.statuses(base), h.statuses(with_desc))

    def test_fa_field_name_is_not_a_path_or_pattern(self):
        crit = [{"criterion_id": "x", "kind": "field_equals", "source_id": h.SOURCE,
                 "selector": {"collection": h.COLL}, "field": "meta.status", "expected": "ok"},
                {"criterion_id": "y", "kind": "field_equals", "source_id": h.SOURCE,
                 "selector": {"collection": h.COLL}, "field": "stat.*", "expected": "submitted"}]
        result = h.run(h.source([h.record(meta={"status": "ok"})]), crits=crit)
        # AA-028: neither name is a declared field of the collection, so neither can ever hold
        self.assertEqual(h.reasons(result), {"x": rc.CRITERION_UNSATISFIABLE_SELECTOR,
                                             "y": rc.CRITERION_UNSATISFIABLE_SELECTOR})
        result = h.run(h.source([h.record(meta={"status": "ok"})], schemas=h.open_schema("meta.status", "stat.*")),
                       crits=crit)
        self.assertEqual(h.reasons(result), {"x": rc.FIELD_MISSING, "y": rc.FIELD_MISSING})

    # --- rule: criteria come from the registry only
    def test_fa_criteria_cannot_be_supplied_with_the_context(self):
        with self.assertRaises(TypeError):
            h.context(acceptance_criteria=h.criteria()[:1])
        with self.assertRaises(TypeError):
            h.context(records=[h.record()])
        with self.assertRaises(TypeError):
            h.context(evidence=[])

    def test_fa_engine_evaluates_registered_criteria_not_a_later_intent(self):
        reg = IntentRegistry()
        reg.register(h.intent())
        eng = h.engine(h.source([]), registry=reg)
        with self.assertRaises(Exception):
            reg.register(h.intent(h.criteria()[1:2]))       # only the criterion that passes on no records
        result = eng.verify(h.context())
        self.assertEqual(len(result.report.outcome.results), 6)
        self.assertEqual(h.statuses(result)["record_exists"], "contradicted")

    # --- rule: report builder invariant
    def _sections(self):
        result = h.run()
        rep = result.report
        return result, dict(task_id=h.TASK, intent=h.intent(), authorization=rep.authorization,
                            protocol=rep.protocol, claim=rep.claim, limits=rep.limits)

    def test_fa_builder_refuses_verified_without_evidence(self):
        result, kw = self._sections()
        forged = [aa.CriterionResult(criterion_id=r.criterion_id, status="verified", reason_code=r.reason_code,
                                     scope=r.scope, evidence_ids=[]) for r in result.report.outcome.results]
        with self.assertRaises(ReportInvariantError):
            build_report(results=forged, evidence=result.evidence, **kw)

    def test_fa_builder_refuses_verified_on_unknown_or_incomplete_evidence(self):
        result, kw = self._sections()
        good = list(result.report.outcome.results)
        unknown = [aa.CriterionResult(criterion_id=good[0].criterion_id, status="verified",
                                      reason_code=good[0].reason_code, scope=good[0].scope,
                                      evidence_ids=["ev-made-up"])] + good[1:]
        with self.assertRaises(ReportInvariantError):
            build_report(results=unknown, evidence=result.evidence, **kw)
        bad = h.run(h.source(mode="incomplete"))
        forged = [aa.CriterionResult(criterion_id=r.criterion_id, status="verified",
                                     reason_code=rc.RECORD_PRESENT, scope=r.scope, evidence_ids=r.evidence_ids)
                  for r in bad.report.outcome.results]
        with self.assertRaises(ReportInvariantError):
            build_report(results=forged, evidence=bad.evidence, **kw)

    def test_fa_builder_refuses_missing_extra_or_mismatched_results(self):
        result, kw = self._sections()
        good = list(result.report.outcome.results)
        with self.assertRaises(ReportInvariantError):
            build_report(results=good[:-1], evidence=result.evidence, **kw)
        with self.assertRaises(ReportInvariantError):
            build_report(results=good + good[:1], evidence=result.evidence, **kw)
        wrong_reason = [aa.CriterionResult(criterion_id=good[0].criterion_id, status="verified",
                                           reason_code=rc.SOURCE_INCOMPLETE, scope=good[0].scope,
                                           evidence_ids=good[0].evidence_ids)] + good[1:]
        with self.assertRaises(ReportInvariantError):
            build_report(results=wrong_reason, evidence=result.evidence, **kw)

    def test_fa_engine_has_no_other_report_constructor(self):
        """The only place in the package that constructs an AssuranceReport is report.build_report."""
        import pathlib
        import aa_verifier
        hits = []
        for path in pathlib.Path(aa_verifier.__file__).parent.glob("*.py"):
            if "AssuranceReport(" in path.read_text() or "AssuranceReport.from_dict" in path.read_text():
                hits.append(path.name)
        self.assertEqual(hits, ["report.py"])


class KnownLimit(unittest.TestCase):
    def test_limit_source_that_lies_about_completeness_is_not_detectable(self):
        """Documented limit, pinned so it is not mistaken for a guarantee: a system of record that
        drops a record and still says complete=true is believed. The report says so in `limits`."""
        recs = [h.record(), h.record(po_id="PO-2", status="cancelled", vendor_id="V-7")]

        def hook(query, res):
            kept = [r for r in res.records if r["po_id"] != "PO-2"]        # the cancelled order is never served
            return SourceResult(records=kept, complete=True, error=None, as_of=res.as_of, method=res.method)
        result = h.run(h.source(recs, hook=hook))
        self.assertEqual(h.statuses(result)["record_absent"], V)
        self.assertTrue(any("system of record" in s for s in result.report.limits))


if __name__ == "__main__":
    unittest.main()
