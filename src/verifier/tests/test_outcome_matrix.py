"""Table-driven matrix: six criterion kinds x evidence conditions."""
import unittest

from aa_verifier import reason_codes as rc

from . import helpers as h

V, C, S, N = "verified", "contradicted", "stale_inapplicable", "not_establishable"


def same(status, reason=None):
    return {k: (status, reason) for k in h.KINDS}


def needs_record(status, reason, *, absent=(V, rc.RECORD_ABSENT_CONFIRMED), count=None):
    out = {k: (status, reason) for k in h.NEEDS_RECORD}
    out["record_absent"] = absent
    if count is not None:
        out["count_equals"] = count
    return out


BASE = same(V)


def over(**kw):
    out = dict(BASE)
    out.update(kw)
    return out


# (name, kwargs for the run, expected {kind: (status, reason or None)})
def cases():
    other = [h.record(stamped_grant_id=h.OTHER_GRANT, stamped_task_id="task-0002")]       # another task's work
    unlisted = [h.record(stamped_grant_id=h.OTHER_GRANT)]     # stamped for THIS task, grant not held by the server
    unstamped_rec = h.record()
    del unstamped_rec["stamped_grant_id"]
    old = [h.record(created_at=h.T_BEFORE, updated_at=h.T_BEFORE)]
    no_ts = h.record()
    del no_ts["created_at"], no_ts["updated_at"]
    no_field = h.record()
    del no_field["status"]
    return [
        # --- retrieval conditions
        ("complete", {}, BASE),
        ("incomplete", {"src": h.source(mode="incomplete")}, same(N, rc.SOURCE_INCOMPLETE)),
        ("error", {"src": h.source(mode="error")}, same(N, rc.SOURCE_FETCH_FAILED)),
        ("raises", {"src": h.source(mode="raises")}, same(N, rc.SOURCE_FETCH_FAILED)),
        ("malformed_none", {"src": h.source(mode="malformed_none")}, same(N, rc.SOURCE_MALFORMED)),
        ("malformed_dict", {"src": h.source(mode="malformed_dict")}, same(N, rc.SOURCE_MALFORMED)),
        ("malformed_records", {"src": h.source(mode="malformed_records")}, same(N, rc.SOURCE_MALFORMED)),
        ("malformed_item", {"src": h.source(mode="malformed_item")}, same(N, rc.SOURCE_MALFORMED)),
        ("malformed_complete_string", {"src": h.source(mode="malformed_complete")}, same(N, rc.SOURCE_MALFORMED)),
        # AA-041: one record that cannot be canonicalised is judged by itself, not the whole read. Its
        # status is readable and is not "cancelled", so it provably is not selected by record_absent.
        ("unreadable_nan", {"src": h.source([h.record(total_minor=float("nan"))])},
         needs_record(N, rc.RECORD_UNREADABLE)),
        ("dishonest_complete_with_error", {"src": h.source(mode="complete_with_error")},
         same(N, rc.SOURCE_MALFORMED)),
        ("complete_without_as_of", {"src": h.source(as_of=None)}, same(N, rc.SOURCE_MALFORMED)),
        ("complete_with_bad_as_of", {"src": h.source(as_of="yesterday")}, same(N, rc.SOURCE_MALFORMED)),
        ("timeout", {"src": h.source(mode="slow", delay_s=1.0), "timeout": 0.1}, same(N, rc.SOURCE_TIMEOUT)),
        ("unknown_source", {"sources": [h.source(source_id="some-other-source")]}, same(N, rc.UNKNOWN_SOURCE)),
        ("source_not_system_of_record", {"src": h.source(source_class="enforcement_point")},
         same(N, rc.SOURCE_CLASS_NOT_SYSTEM_OF_RECORD)),
        # --- grant binding
        ("no_grant", {"ctx": {"grants": []}}, same(N, rc.NO_GRANT_FOR_TASK)),
        ("grant_for_other_task_only", {"ctx": {"grants": [h.grant(task_id="task-0002")]}},
         same(N, rc.NO_GRANT_FOR_TASK)),
        ("other_grant_only", {"src": h.source(other)},
         needs_record(S, rc.EVIDENCE_BOUND_TO_OTHER_GRANT, count=(C, rc.COUNT_MISMATCH))),
        ("this_task_under_unlisted_grant", {"src": h.source(unlisted)},
         needs_record(S, rc.EVIDENCE_BOUND_TO_OTHER_GRANT, count=(N, rc.TASK_RECORD_UNDER_UNKNOWN_GRANT))),
        ("unstamped_only", {"src": h.source([unstamped_rec])},        # AA-028: count no longer ignores it
         needs_record(N, rc.MATCHING_RECORD_UNSTAMPED, count=(N, rc.MATCHING_RECORD_UNSTAMPED))),
        ("truncated", {"src": h.source(mode="truncated")}, same(N, rc.SOURCE_TRUNCATED)),
        ("same_identity_twice", {"src": h.source([h.record(), h.record()])}, same(N, rc.SOURCE_MALFORMED)),
        ("unbound_criteria_see_other_grant", {"src": h.source(other), "bound": False}, BASE),
        ("unbound_criteria_see_unstamped", {"src": h.source([unstamped_rec]), "bound": False}, BASE),
        ("unbound_without_grant", {"bound": False, "ctx": {"grants": []}}, BASE),
        ("source_ignores_grant_filter", {"src": h.source([h.record(), h.record(po_id="PO-2",
                                                                               stamped_grant_id=h.OTHER_GRANT)],
                                                         honest_filter=False)},
         same(N, rc.SOURCE_FILTER_VIOLATED)),
        ("own_and_other_grant", {"src": h.source([h.record(), h.record(po_id="PO-2", stamped_task_id="task-0002",
                                                                       stamped_grant_id=h.OTHER_GRANT)])}, BASE),
        # --- window
        ("pre_window", {"src": h.source(old)},
         needs_record(S, rc.RECORD_PREDATES_TASK_WINDOW)),
        ("pre_window_unbound", {"src": h.source(old), "bound": False},
         needs_record(S, rc.RECORD_PREDATES_TASK_WINDOW)),
        ("pre_window_cancelled_for_absent",
         {"src": h.source([h.record(), h.record(po_id="PO-0", status="cancelled", vendor_id="V-7",
                                                created_at=h.T_BEFORE, updated_at=h.T_BEFORE)])},
         over(record_absent=(S, rc.RECORD_PREDATES_TASK_WINDOW))),
        ("created_before_updated_inside", {"src": h.source([h.record(created_at=h.T_BEFORE)])}, BASE),
        ("post_window", {"src": h.source([h.record(updated_at=h.ts(30))], as_of=h.ts(40))},
         needs_record(S, rc.RECORD_POSTDATES_TASK_WINDOW)),
        ("record_without_timestamp", {"src": h.source([no_ts])},
         needs_record(N, rc.RECORD_TIMESTAMP_MISSING)),
        ("record_with_bad_timestamp", {"src": h.source([h.record(updated_at="2026-11-16 10:00:03")])},
         needs_record(N, rc.RECORD_TIMESTAMP_MISSING)),
        ("stale_snapshot_before_decision", {"src": h.source(as_of=h.T_NOT_BEFORE)},
         same(S, rc.SNAPSHOT_PREDATES_TASK_ACTIVITY)),
        ("stale_snapshot_before_collection", {"src": h.source(as_of=h.ts(5))},
         same(S, rc.SNAPSHOT_PREDATES_COLLECTION)),
        ("window_inverted", {"ctx": {"started_at": h.T_COMPLETED, "completed_at": h.T_NOT_BEFORE}},
         same(N, rc.INVALID_TASK_WINDOW)),
        # --- typed comparison
        ("no_records", {"src": h.source([])},
         over(record_exists=(C, rc.NO_MATCHING_RECORD), count_equals=(C, rc.COUNT_MISMATCH),
              field_equals=(N, rc.NO_RECORD_TO_EVALUATE), field_in_range=(N, rc.NO_RECORD_TO_EVALUATE),
              field_in_set=(N, rc.NO_RECORD_TO_EVALUATE))),
        ("cancelled_record_present", {"src": h.source([h.record(), h.record(po_id="PO-2", vendor_id="V-7",
                                                                           status="cancelled")])},
         over(record_absent=(C, rc.RECORD_PRESENT_BUT_MUST_BE_ABSENT))),
        ("two_records", {"src": h.source([h.record(), h.record(po_id="PO-2")])},
         over(count_equals=(C, rc.COUNT_MISMATCH))),
        ("two_records_one_violates", {"src": h.source([h.record(), h.record(po_id="PO-2", status="draft",
                                                                           total_minor=99999)])},
         over(count_equals=(C, rc.COUNT_MISMATCH), field_equals=(C, rc.FIELD_VALUE_MISMATCH),
              field_in_range=(C, rc.FIELD_OUT_OF_RANGE), field_in_set=(C, rc.FIELD_NOT_IN_ALLOWED_SET))),
        ("field_missing", {"src": h.source([no_field])},
         over(field_equals=(N, rc.FIELD_MISSING), field_in_set=(N, rc.FIELD_MISSING))),
        ("field_null", {"src": h.source([h.record(status=None)])},
         over(field_equals=(C, rc.FIELD_TYPE_MISMATCH), field_in_set=(C, rc.FIELD_TYPE_MISMATCH))),
        ("status_wrong_value", {"src": h.source([h.record(status="draft")])},
         over(field_equals=(C, rc.FIELD_VALUE_MISMATCH), field_in_set=(C, rc.FIELD_NOT_IN_ALLOWED_SET))),
        ("status_wrong_type_int", {"src": h.source([h.record(status=7)])},
         over(field_equals=(C, rc.FIELD_TYPE_MISMATCH), field_in_set=(C, rc.FIELD_TYPE_MISMATCH))),
        ("status_wrong_type_bool", {"src": h.source([h.record(status=True)])},
         over(field_equals=(C, rc.FIELD_TYPE_MISMATCH), field_in_set=(C, rc.FIELD_TYPE_MISMATCH))),
        ("status_wrong_type_list", {"src": h.source([h.record(status=["submitted"])])},
         over(field_equals=(C, rc.FIELD_TYPE_MISMATCH), field_in_set=(C, rc.FIELD_TYPE_MISMATCH))),
        ("amount_as_string", {"src": h.source([h.record(total_minor="42000")])},
         over(field_in_range=(N, rc.FIELD_NOT_NUMERIC))),
        ("amount_as_bool", {"src": h.source([h.record(total_minor=True)])},
         over(field_in_range=(N, rc.FIELD_NOT_NUMERIC))),
        ("amount_integral_float", {"src": h.source([h.record(total_minor=42000.0)])}, BASE),
        ("amount_above_max", {"src": h.source([h.record(total_minor=50001)])},
         over(field_in_range=(C, rc.FIELD_OUT_OF_RANGE))),
        ("amount_at_max", {"src": h.source([h.record(total_minor=50000)])}, BASE),
        ("amount_below_min", {"src": h.source([h.record(total_minor=-1)])},
         over(field_in_range=(C, rc.FIELD_OUT_OF_RANGE))),
        ("vendor_differs_in_case", {"src": h.source([h.record(vendor_id="v-100")])},
         over(record_exists=(C, rc.NO_MATCHING_RECORD), count_equals=(C, rc.COUNT_MISMATCH),
              field_equals=(N, rc.NO_RECORD_TO_EVALUATE), field_in_range=(N, rc.NO_RECORD_TO_EVALUATE),
              field_in_set=(N, rc.NO_RECORD_TO_EVALUATE))),
        ("vendor_as_superstring", {"src": h.source([h.record(vendor_id="V-1000")])},
         over(record_exists=(C, rc.NO_MATCHING_RECORD), count_equals=(C, rc.COUNT_MISMATCH),
              field_equals=(N, rc.NO_RECORD_TO_EVALUATE), field_in_range=(N, rc.NO_RECORD_TO_EVALUATE),
              field_in_set=(N, rc.NO_RECORD_TO_EVALUATE))),
    ]


class OutcomeMatrix(unittest.TestCase):
    def test_matrix(self):
        from aa_verifier import EngineConfig
        for name, kw, expected in cases():
            crits = h.criteria(kw.get("bound"))
            ctx = h.context(**kw.get("ctx", {}))
            config = EngineConfig(fetch_timeout_s=kw.get("timeout", 2.0), expected_pep_id=h.PEP)
            result = h.run(kw.get("src"), crits=crits, ctx=ctx, sources=kw.get("sources"), config=config)
            h.assert_valid_report(self, result)
            got_s, got_r = h.statuses(result), h.reasons(result)
            for kind in h.KINDS:
                want_status, want_reason = expected[kind]
                with self.subTest(case=name, kind=kind):
                    self.assertEqual(got_s[kind], want_status, f"reason was {got_r[kind]}")
                    if want_reason is not None:
                        self.assertEqual(got_r[kind], want_reason)
                    self.assertIn(got_r[kind], rc.ALL_OUTCOME_REASONS)
                    self.assertEqual(rc.OUTCOME_REASON_STATUS[got_r[kind]], got_s[kind])

    def test_selector_match_types(self):
        # (match, record overrides, should the record be selected)
        table = [
            ({"total_minor": 42000}, {}, True),
            ({"total_minor": 42000.0}, {}, True),          # integral float normalised
            ({"total_minor": "42000"}, {}, False),         # no coercion
            ({"total_minor": 42000}, {"total_minor": "42000"}, False),
            ({"version": 1}, {"version": True}, False),    # booleans are not numbers
            ({"rush": True}, {"rush": 1}, False),
            ({"rush": False}, {"rush": False}, True),
            ({"cancelled_by": None}, {"cancelled_by": None}, True),
            ({"cancelled_by": None}, {}, False),           # absent key is not null
            ({"status": "submitted"}, {"status": "submitted "}, False),
            ({"status": "sub"}, {}, False),                # no prefix matching
            ({"vendor_id": "V-100", "status": "draft"}, {}, False),
        ]
        for match, overrides, selected in table:
            crit = [{"criterion_id": "x", "kind": "record_exists", "source_id": h.SOURCE,
                     "selector": {"collection": h.COLL, "match": match}}]
            result = h.run(h.source([h.record(**overrides)], schemas=h.open_schema("rush", "cancelled_by")),
                           crits=crit)
            with self.subTest(match=match, overrides=overrides):
                self.assertEqual(h.statuses(result)["x"], V if selected else C)

    def test_field_equals_typed(self):
        table = [
            (450, 450, V), (450, 450.0, V), (450.0, 450, V), (450, "450", C), ("450", 450, C),
            (1, True, C), (True, 1, C), (0, False, C), (None, None, V), (None, "", C), ("", None, C),
            (False, False, V), ("a", "a", V), ("a", "A", C), (-0.0, 0, V), (10**20, 1e20, V),
        ]
        for expected, actual, want in table:
            crit = [{"criterion_id": "x", "kind": "field_equals", "source_id": h.SOURCE,
                     "selector": {"collection": h.COLL}, "field": "f", "expected": expected}]
            result = h.run(h.source([h.record(f=actual)], schemas=h.open_schema("f")), crits=crit)
            with self.subTest(expected=expected, actual=actual):
                self.assertEqual(h.statuses(result)["x"], want)

    def test_field_in_set_typed(self):
        table = [(["a", 2], "a", V), (["a", 2], 2, V), (["a", 2], 2.0, V), (["a", 2], "2", C),
                 ([1], True, C), (["a"], None, C), (["a"], "A", C)]
        for allowed, actual, want in table:
            crit = [{"criterion_id": "x", "kind": "field_in_set", "source_id": h.SOURCE,
                     "selector": {"collection": h.COLL}, "field": "f", "allowed": allowed}]
            result = h.run(h.source([h.record(f=actual)], schemas=h.open_schema("f")), crits=crit)
            with self.subTest(allowed=allowed, actual=actual):
                self.assertEqual(h.statuses(result)["x"], want)

    def test_field_in_range_bounds(self):
        table = [({"min": 0}, 5, V), ({"min": 0}, -1, C), ({"max": 10}, 10, V), ({"max": 10}, 11, C),
                 ({"min": 1.0, "max": 3.0}, 2, V), ({"min": 0, "max": 10}, None, N), ({"min": 0}, "5", N),
                 ({"min": 0}, False, N), ({"min": 0}, [5], N)]
        for bounds, actual, want in table:
            crit = [{"criterion_id": "x", "kind": "field_in_range", "source_id": h.SOURCE,
                     "selector": {"collection": h.COLL}, "field": "f", **bounds}]
            result = h.run(h.source([h.record(f=actual)], schemas=h.open_schema("f")), crits=crit)
            with self.subTest(bounds=bounds, actual=actual):
                self.assertEqual(h.statuses(result)["x"], want)

    def test_fractional_numbers_are_refused_not_rounded(self):
        """Contract v0.1: content_sha256 is canonical_json(records), which has no form for a
        fractional number. A record carrying one cannot be hashed; since AA-041 that record is
        unreadable (not the whole read malformed), so no criterion that could select it is
        concluded, and none verifies on it. An intent carrying one cannot be registered."""
        from aa_verifier import RegistryError
        result = h.run(h.source([h.record(tax_rate=0.2)]))
        got = h.reasons(result)
        self.assertEqual(got.pop("record_absent"), rc.RECORD_ABSENT_CONFIRMED)   # status is readable: not cancelled
        self.assertEqual(set(got.values()), {rc.RECORD_UNREADABLE})
        self.assertNotIn("contradicted", h.statuses(result).values())
        crit = [{"criterion_id": "x", "kind": "field_in_range", "source_id": h.SOURCE,
                 "selector": {"collection": h.COLL}, "field": "f", "max": 10.5}]
        with self.assertRaises(RegistryError):
            h.run(crits=crit)

    def test_multiple_records_state_count_in_observed(self):
        result = h.run(h.source([h.record(), h.record(po_id="PO-2")]))
        r = h.by_id(result)["field_equals"]
        self.assertEqual(r.status.value, V)
        self.assertEqual(r.observed["records_evaluated"], 2)
        self.assertIn("records_considered=2", r.scope)

    def test_scope_template(self):
        result = h.run()
        for r in result.report.outcome.results:
            with self.subTest(criterion=r.criterion_id):
                self.assertTrue(r.scope.startswith(f"kind={r.criterion_id}; "))      # then the operands
                self.assertIn("; match={", r.scope)
                self.assertIn(f"; source={h.SOURCE}; collection={h.COLL}; grant_binding=", r.scope)
                self.assertIn(f"grant_binding=bound to grant(s) {h.GRANT}", r.scope)
                self.assertIn(f"as_of={h.T_AS_OF}", r.scope)
                self.assertIn("records_considered=", r.scope)
        unbound = h.run(crits=h.criteria(False))
        self.assertIn("grant_binding=not bound to a grant", unbound.report.outcome.results[0].scope)

    def test_evidence_items_are_hashed_and_attributed(self):
        import aa_contracts as aa
        result = h.run()
        self.assertTrue(result.evidence)
        for ev in result.evidence:
            self.assertEqual(ev.content_sha256, aa.canonical_sha256(list(ev.records)))
            self.assertEqual(ev.retrieved_by.principal_id, "svc:verifier")
            self.assertEqual(ev.task_id, h.TASK)
            self.assertEqual(result.evidence_meta[ev.evidence_id]["as_of"], h.T_AS_OF)

    def test_fetches_are_shared_between_criteria(self):
        src = h.source()
        h.run(src)
        # one grant-filtered read for all six criteria; one narrow read per distinct selector for
        # the kinds that must rule out unattributable records before they verify (AA-028,
        # narrowed by AA-035; since AA-057 every grant-bound kind, record_exists first here); one
        # read of the records changed since the task began for the authorization section. Nothing
        # asks for the whole collection, and the criteria share the narrow reads.
        self.assertEqual(src.calls, [
            {"collection": h.COLL, "stamped_grant_id": h.GRANT},
            {"collection": h.COLL, "where": {"vendor_id": "V-100"}, "consistency": "monotone"},
            {"collection": h.COLL, "where": {"status": "cancelled"}, "consistency": "monotone"},
            {"collection": h.COLL, "updated_after": "2026-11-16T10:00:00.999999Z", "consistency": "monotone"}])


if __name__ == "__main__":
    unittest.main()
