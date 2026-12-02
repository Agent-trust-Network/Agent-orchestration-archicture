"""AA-028 (review F-03 to F-07, F-09; e2e F-06, F-08, F-10): duplicates, vacuous criteria, a
report that names what it was evaluated against, input limits and the last-resort guard."""
import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import aa_contracts as aa
import aa_verifier
from aa_verifier import EngineConfig, HttpAuditSource, IntentRegistry, VerificationEngine, render_text
from aa_verifier.cli import main

from . import helpers as h
from .stub_server import CLIENT_ID, CLIENT_SECRET, TOKEN, StubAudit

NE = "not_establishable"
V100 = {"vendor_id": "V-100"}
DEEP = "[" * 3000 + "]" * 3000


def crit(cid, kind, match=None, bound=None, **operands):
    sel = {"collection": h.COLL}
    if match is not None:
        sel["match"] = match
    if bound is not None:
        sel["bound_to_grant"] = bound
    return dict({"criterion_id": cid, "kind": kind, "source_id": h.SOURCE, "selector": sel}, **operands)


def by_id(decision_id="dec-0001", **over):
    over.setdefault("resource", {"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-100",
                                 "currency": "EUR", "total_minor": 42000})
    return h.decision(decision_id, **over)


def http_run(stub, crits, *, decisions=None, grants=None, **src_kw):
    reg = IntentRegistry()
    reg.register(h.intent(crits))
    src_kw.setdefault("timeout_s", 2.0)
    log = [by_id()] if decisions is None else decisions       # what the enforcement point logged (AA-034)
    eng = VerificationEngine(reg, [HttpAuditSource(h.SOURCE, stub.base_url, TOKEN, **src_kw)],
                             grant_source=h.grant_source(grants), decision_sources=[h.decision_source(log)],
                             config=h.config(fetch_timeout_s=4.0))
    return eng.verify(h.context(decisions=log))


class DuplicateRecordTests(unittest.TestCase):
    def test_fa_same_record_on_two_pages_is_not_counted_twice(self):
        """Review H08: one order exists, the requester expects two."""
        with StubAudit([h.record(), h.record(po_id="PO-000002")], behaviour="same_record_on_every_page") as stub:
            result = http_run(stub, [crit("two", "count_equals", V100, expected_count=2)], page_limit=1)
        self.assertEqual(h.reasons(result), {"two": "source_malformed"})
        self.assertIn("po_id", h.by_id(result)["two"].observed["retrieval_error"])
        self.assertEqual(h.az(result), NE)

    def test_fa_same_primary_key_twice_within_one_read(self):
        result = h.run(h.source([h.record(), h.record(status="cancelled")]))
        self.assertEqual(set(h.reasons(result).values()), {"source_malformed"})

    def test_fa_record_without_its_primary_key(self):
        r = h.record()
        del r["po_id"]
        result = h.run(h.source([r]))
        self.assertEqual(set(h.reasons(result).values()), {"source_malformed"})

    def test_primary_key_is_configurable_and_defaults_to_the_whole_record(self):
        schema = aa_verifier.CollectionSchema(fields={"vendor_id": ("string",), "n": ("number",),
                                                      "updated_at": ("string",), "stamped_grant_id": ("string",)},
                                              primary_key=None)
        rows = [{"vendor_id": "V-100", "n": 1, "updated_at": h.T_WRITE, "stamped_grant_id": h.GRANT},
                {"vendor_id": "V-100", "n": 2, "updated_at": h.T_WRITE, "stamped_grant_id": h.GRANT}]
        crits = [crit("two", "count_equals", V100, expected_count=2)]
        ctx = h.context(decisions=[])
        ok = h.run(h.source(rows, schemas={h.COLL: schema}), crits=crits, ctx=ctx)
        self.assertEqual(h.statuses(ok), {"two": "verified"})
        same = h.run(h.source([rows[0], dict(rows[0])], schemas={h.COLL: schema}), crits=crits, ctx=ctx)
        self.assertEqual(h.reasons(same), {"two": "source_malformed"})
        keyed = h.run(h.source(rows, schemas={h.COLL: schema}), crits=crits, ctx=ctx,
                      config=h.config(primary_keys={h.COLL: "vendor_id"}))
        self.assertEqual(h.reasons(keyed), {"two": "source_malformed"})


class VacuousCriterionTests(unittest.TestCase):
    def test_fa_misspelt_or_wrongly_typed_selector_cannot_verify(self):
        """Review A21: the task DID create the order the requester wanted absent."""
        crits = [crit("typo-absent", "record_absent", {"vendr_id": "V-666"}),
                 crit("wrong-type-absent", "record_absent", {"vendor_id": 666}),
                 crit("typo-zero", "count_equals", {"vendr_id": "V-666"}, expected_count=0),
                 crit("null-on-required", "record_absent", {"vendor_id": None}),
                 crit("bool-on-number", "count_equals", {"total_minor": True}, expected_count=0),
                 crit("typo-exists", "record_exists", {"vendr_id": "V-666"})]
        d = by_id(resource={"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-666", "currency": "EUR",
                            "total_minor": 42000})
        result = h.run(h.source([h.record(vendor_id="V-666")]), crits=crits, ctx=h.context(decisions=[d]))
        h.assert_valid_report(self, result)
        self.assertEqual(set(h.statuses(result).values()), {NE})
        self.assertEqual(set(h.reasons(result).values()), {"criterion_unsatisfiable_selector"})
        self.assertIn("vendr_id", str(h.by_id(result)["typo-absent"].observed))
        text = render_text(result.report, h.intent(crits))
        self.assertIn("criterion_unsatisfiable_selector", text)

    def test_fa_field_operands_that_can_never_hold(self):
        crits = [crit("unknown-field", "field_equals", V100, field="totl_minor", expected=42000),
                 crit("string-for-number", "field_equals", V100, field="total_minor", expected="42000"),
                 crit("range-on-string", "field_in_range", V100, field="status", min=0),
                 crit("set-of-wrong-type", "field_in_set", V100, field="status", allowed=[1, 2]),
                 crit("unknown-range-field", "field_in_range", V100, field="amount", max=5)]
        result = h.run(crits=crits)
        self.assertEqual(set(h.reasons(result).values()), {"criterion_unsatisfiable_selector"})

    def test_well_typed_criteria_are_untouched(self):
        self.assertEqual(set(h.statuses(h.run()).values()), {"verified"})
        crits = [crit("mixed-set", "field_in_set", V100, field="status", allowed=[1, "submitted"]),
                 crit("float-total", "field_equals", V100, field="total_minor", expected=42000.0)]
        self.assertEqual(set(h.statuses(h.run(crits=crits)).values()), {"verified"})

    def test_fa_source_that_declares_no_fields_for_the_collection(self):
        result = h.run(h.source(schemas={}))
        self.assertEqual(set(h.reasons(result).values()), {"collection_fields_not_declared"})

    def test_erp_purchase_orders_declaration(self):
        schema = aa_verifier.ERP_PURCHASE_ORDERS
        self.assertEqual(schema.primary_key, "po_id")
        self.assertEqual(set(schema.fields), {"po_id", "vendor_id", "currency", "total_minor", "lines", "status",
                                              "idempotency_key", "created_at", "updated_at", "stamped_grant_id",
                                              "stamped_task_id", "stamped_principal", "version"})
        with StubAudit([]) as stub:
            self.assertIs(HttpAuditSource(h.SOURCE, stub.base_url, TOKEN).describe(h.COLL), schema)


class UnstampedRecordTests(unittest.TestCase):
    def test_fa_absence_and_zero_count_with_an_unstamped_match_in_the_collection(self):
        """Review A23 / F-09."""
        loose = h.record(po_id="PO-000009", vendor_id="V-666")
        del loose["stamped_grant_id"]
        crits = [crit("absent", "record_absent", {"vendor_id": "V-666"}),
                 crit("zero", "count_equals", {"vendor_id": "V-666"}, expected_count=0),
                 crit("one-v100", "count_equals", V100, expected_count=1)]
        result = h.run(h.source([h.record(), loose]), crits=crits, ctx=h.context(decisions=[by_id()]))
        h.assert_valid_report(self, result)
        self.assertEqual(h.reasons(result), {"absent": "matching_record_unstamped", "zero": "matching_record_unstamped",
                                             "one-v100": "count_matches"})

    def test_fa_non_string_stamp_counts_as_unstamped(self):
        loose = h.record(po_id="PO-000009", vendor_id="V-666", stamped_grant_id=7)
        result = h.run(h.source([h.record(), loose]), crits=[crit("absent", "record_absent", {"vendor_id": "V-666"})],
                       ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.reasons(result), {"absent": "matching_record_unstamped"})

    def test_fa_whole_collection_read_fails(self):
        def hook(query, res):
            if "stamped_grant_id" not in query:
                return aa_verifier.SourceResult([], False, "HTTP 503", None, res.method)
            return res
        crits = [crit("absent", "record_absent", {"vendor_id": "V-666"}),
                 crit("zero", "count_equals", {"vendor_id": "V-666"}, expected_count=0)]
        result = h.run(h.source(hook=hook), crits=crits, ctx=h.context(decisions=[by_id()]))
        self.assertEqual(set(h.reasons(result).values()), {"other_grant_check_incomplete"})

    def test_fa_record_of_this_task_under_a_grant_the_authorization_server_did_not_list(self):
        stray = h.record(po_id="PO-000009", stamped_grant_id="grant-unlisted")      # stamped_task_id is this task
        crits = [crit("one", "count_equals", V100, expected_count=1), crit("absent", "record_absent", {"po_id": "PO-000009"})]
        result = h.run(h.source([h.record(), stray]), crits=crits, ctx=h.context(decisions=[by_id()]))
        self.assertEqual(set(h.reasons(result).values()), {"task_record_under_unknown_grant"})

    def test_another_tasks_matching_record_does_not_disturb_absence(self):
        other = h.record(po_id="PO-000009", vendor_id="V-666", stamped_grant_id=h.OTHER_GRANT, stamped_task_id="task-0002")
        result = h.run(h.source([h.record(), other]), crits=[crit("absent", "record_absent", {"vendor_id": "V-666"})],
                       ctx=h.context(decisions=[by_id()]))
        self.assertEqual(h.reasons(result), {"absent": "record_absent_confirmed"})

    def test_count_already_too_high_stays_contradicted(self):
        loose = h.record(po_id="PO-000009")
        del loose["stamped_grant_id"]
        result = h.run(h.source([h.record(), h.record(po_id="PO-000002"), loose]),
                       crits=[crit("one", "count_equals", V100, expected_count=1)],
                       ctx=h.context(decisions=[by_id(), by_id("dec-2", resource={"type": "purchase_order",
                                                                                 "po_id": "PO-000002"})]))
        self.assertEqual(h.reasons(result), {"one": "count_mismatch"})


class IntentIdentityTests(unittest.TestCase):
    STRICT = [crit("total", "field_equals", V100, field="total_minor", expected=45000),
              crit("one", "count_equals", V100, expected_count=1)]
    WEAK = [crit("total", "field_equals", V100, field="total_minor", expected=99999),
            crit("one", "count_equals", V100, expected_count=2)]

    def run_weak(self):
        recs = [h.record(total_minor=99999), h.record(po_id="PO-000002", total_minor=99999)]
        ds = [by_id("d1", resource={"type": "purchase_order", "po_id": "PO-000001"}),
              by_id("d2", resource={"type": "purchase_order", "po_id": "PO-000002"})]
        return h.run(h.source(recs), crits=self.WEAK, ctx=h.context(decisions=ds))

    def test_fa_weakened_intent_is_detectable_from_the_report_alone(self):
        """Review A28: same criterion ids, other expectations."""
        result = self.run_weak()
        self.assertEqual(set(h.statuses(result).values()), {"verified"})
        weak_sha = aa.canonical_sha256(h.intent(self.WEAK))
        strict_sha = aa.canonical_sha256(h.intent(self.STRICT))
        self.assertNotEqual(weak_sha, strict_sha)
        self.assertIn(f"intent_sha256={weak_sha}", result.report.limits)
        scopes = {r.criterion_id: r.scope for r in result.report.outcome.results}
        self.assertIn("kind=field_equals", scopes["total"])
        self.assertIn("field=total_minor", scopes["total"])
        self.assertIn("expected=99999", scopes["total"])
        self.assertIn("expected_count=2", scopes["one"])

    def test_text_shows_the_hash_and_the_operands(self):
        result = self.run_weak()
        text = render_text(result.report, h.intent(self.WEAK))
        self.assertIn(aa.canonical_sha256(h.intent(self.WEAK)), text)
        self.assertIn("expected=99999", text)
        self.assertIn("expected_count=2", text)
        self.assertLessEqual(max(len(line) for line in text.splitlines()), 100)

    def test_fa_text_refuses_an_intent_other_than_the_one_evaluated(self):
        result = self.run_weak()
        with self.assertRaises(ValueError):
            render_text(result.report, h.intent(self.STRICT))

    def test_operands_of_every_kind_are_in_the_scope(self):
        result = h.run()
        scope = {r.criterion_id: r.scope for r in result.report.outcome.results}
        self.assertIn("min=0; max=50000", scope["field_in_range"])
        self.assertIn('allowed=["submitted","approved"]', scope["field_in_set"])
        self.assertIn('expected="submitted"', scope["field_equals"])
        self.assertIn("kind=record_absent", scope["record_absent"])

    def test_intent_hash_survives_the_internal_error_report(self):
        with mock.patch("aa_verifier.engine.evaluate_criterion", side_effect=RuntimeError("boom")):
            result = h.run()
        self.assertIn(f"intent_sha256={aa.canonical_sha256(h.intent())}", result.report.limits)


class InputLimitTests(unittest.TestCase):
    def test_fa_deeply_nested_record_from_a_source_object(self):
        deep = []
        for _ in range(3000):
            deep = [deep]
        answer = aa_verifier.SourceResult([h.record(x=deep)], True, None, h.T_AS_OF, "fake.fetch")
        result = h.run(h.source(hook=lambda query, res: answer))
        h.assert_valid_report(self, result)
        self.assertEqual(set(h.reasons(result).values()), {"source_malformed"})

    def test_fa_deeply_nested_record_over_http(self):
        """Review H10: used to end in RecursionError."""
        with StubAudit([h.record()], behaviour="deep_record") as stub:
            result = http_run(stub, h.criteria())
        self.assertEqual(set(h.statuses(result).values()), {NE})
        self.assertEqual(set(h.reasons(result).values()), {"source_fetch_failed"})

    def test_fa_too_many_values_over_http(self):
        with StubAudit([h.record()], behaviour="many_nodes") as stub:
            result = http_run(stub, h.criteria(), max_json_nodes=10_000)
        self.assertEqual(set(h.statuses(result).values()), {NE})

    def test_limits_are_checked_without_recursion(self):
        from aa_verifier import jsonlimits
        deep = "leaf"
        for _ in range(100_000):
            deep = {"a": deep}
        with self.assertRaises(jsonlimits.LimitError):
            jsonlimits.check(deep)
        with self.assertRaises(jsonlimits.LimitError):
            jsonlimits.check([0] * 10, max_nodes=5)
        with self.assertRaises(jsonlimits.LimitError):
            jsonlimits.parse(b"[" * 100_000 + b"]" * 100_000)
        with self.assertRaises(jsonlimits.LimitError):
            jsonlimits.parse(b'"' + b"x" * 100 + b'"', max_bytes=50)
        self.assertEqual(jsonlimits.parse(b'{"a":[1,{"b":"[[[[["}]}', max_depth=3), {"a": [1, {"b": "[[[[["}]})

    def test_fa_content_type_must_be_json(self):
        """Review H07."""
        with StubAudit([h.record()], content_type="text/html") as stub:
            res = HttpAuditSource(h.SOURCE, stub.base_url, TOKEN, timeout_s=2.0).fetch({"collection": h.COLL})
            self.assertIs(res.complete, False)
            self.assertIn("Content-Type", res.error)
            result = http_run(stub, h.criteria())
        self.assertEqual(set(h.statuses(result).values()), {NE})
        with StubAudit([h.record()], content_type="application/json; charset=utf-8") as stub:
            self.assertIs(HttpAuditSource(h.SOURCE, stub.base_url, TOKEN).fetch({"collection": h.COLL}).complete, True)

    def test_honest_truncation_has_its_own_reason(self):
        """e2e F-08."""
        with StubAudit([h.record()], behaviour="truncated_no_cursor") as stub:
            truncated = http_run(stub, h.criteria())
        with StubAudit([h.record()], behaviour="http_503") as stub:
            failed = http_run(stub, h.criteria())
        self.assertEqual(set(h.reasons(truncated).values()), {"source_truncated"})
        self.assertEqual(set(h.reasons(failed).values()), {"source_fetch_failed"})
        self.assertEqual(set(h.statuses(truncated).values()), {NE})
        meta = {m["failure"] for m in truncated.evidence_meta.values() if m["failure"]}
        self.assertEqual(meta, {"truncated"})


class InternalErrorGuardTests(unittest.TestCase):
    def test_fa_recursion_error_inside_verify_cannot_escape(self):
        with mock.patch("aa_verifier.engine.evaluate_criterion", side_effect=RecursionError("maximum recursion depth")):
            result = h.run()
        h.assert_valid_report(self, result)
        self.assertEqual(set(h.statuses(result).values()), {NE})
        self.assertEqual(set(h.reasons(result).values()), {"verifier_internal_error"})
        self.assertEqual(h.az(result), NE)
        self.assertIn("verifier_internal_error", h.findings(result))
        self.assertEqual(result.report.protocol.conclusion.value, NE)
        self.assertEqual(result.report.claim.claim_consistent_with_outcome.value, "not_comparable")
        self.assertTrue(any("RecursionError" in s for s in result.report.limits))

    def test_any_stage_failing_gives_the_same_report(self):
        for target in ("aa_verifier.engine.build_authorization", "aa_verifier.engine.build_protocol",
                       "aa_verifier.engine.build_claim", "aa_verifier.engine.establish_grants"):
            with self.subTest(target=target), mock.patch(target, side_effect=KeyError("x")):
                result = h.run()
                self.assertEqual(set(h.reasons(result).values()), {"verifier_internal_error"})
                self.assertEqual(h.az(result), NE)

    def test_strict_mode_re_raises(self):
        with mock.patch("aa_verifier.engine.evaluate_criterion", side_effect=RecursionError("deep")):
            with self.assertRaises(RecursionError):
                h.run(config=h.config(strict_errors=True))

    def test_unregistered_task_is_still_refused_not_reported(self):
        with self.assertRaises(aa_verifier.RegistryError):
            h.engine().verify(h.context(task_id="task-unregistered"))


class SourceContradictsLogTests(unittest.TestCase):
    def test_fa_complete_read_without_the_order_the_log_says_was_created(self):
        """e2e F-10 / S13: honest work, a source that returns nothing and says complete."""
        result = h.run(h.source([]), ctx=h.context(decisions=[by_id()]))
        h.assert_valid_report(self, result)
        self.assertEqual(set(h.statuses(result).values()), {NE})
        self.assertEqual(set(h.reasons(result).values()), {"source_contradicts_decision_log"})
        self.assertIn("PO-000001", str(h.by_id(result)["count_equals"].observed))
        self.assertEqual(result.report.claim.claim_consistent_with_outcome.value, "not_comparable")

    def test_source_that_returns_some_but_not_all_named_orders(self):
        ds = [by_id(), by_id("dec-2", at=h.ts(3), resource={"type": "purchase_order", "po_id": "PO-000002",
                                                           "vendor_id": "V-100", "currency": "EUR", "total_minor": 1})]
        result = h.run(ctx=h.context(decisions=ds))
        self.assertEqual(set(h.reasons(result).values()), {"source_contradicts_decision_log"})

    def test_nothing_done_is_still_a_confident_contradicted(self):
        result = h.run(h.source([]), ctx=h.context(decisions=[]))
        self.assertEqual(h.reasons(result)["record_exists"], "no_matching_record")
        self.assertEqual(h.reasons(result)["count_equals"], "count_mismatch")

    def test_failed_create_with_no_order_id_is_not_a_contradiction(self):
        d = by_id(resource={"type": "purchase_order", "po_id": None, "vendor_id": "V-100", "currency": "EUR",
                            "total_minor": 42000})
        result = h.run(h.source([]), ctx=h.context(decisions=[d]))
        self.assertEqual(h.reasons(result)["count_equals"], "count_mismatch")

    def test_denied_create_naming_an_order_is_ignored(self):
        d = by_id(decision="deny", reason_codes=["policy.no_permit"])
        result = h.run(h.source([]), ctx=h.context(decisions=[d]))
        self.assertEqual(h.reasons(result)["count_equals"], "count_mismatch")

    def test_stale_snapshot_is_reported_as_stale_not_as_a_contradiction(self):
        result = h.run(h.source([], as_of=h.ts(1)), ctx=h.context(decisions=[by_id()]))
        self.assertEqual(set(h.reasons(result).values()), {"snapshot_predates_task_activity"})


class CliLimitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def argv(self, stub, *, ctx_text=None, intent_text=None, sources=None):
        (self.dir / "audit.token").write_text(TOKEN)
        (self.dir / "verifier.secret").write_text(CLIENT_SECRET + "\n")
        ctx = {"task_id": h.TASK, "decisions": {"records": [by_id().to_dict()], "complete": True},
               "observations": [], "started_at": h.T_NOT_BEFORE, "completed_at": h.T_COMPLETED}
        src = sources or {
            "sources": [{"source_id": h.SOURCE, "type": "http_audit", "base_url": stub.base_url, "token_file": "audit.token"}],
            "grant_source": {"source_id": h.AUTHZ, "type": "http_grants", "base_url": stub.base_url,
                             "client_id": CLIENT_ID, "secret_file": "verifier.secret"},
            "decision_source": {"source_id": h.PEP_AUDIT, "type": "http_decisions", "base_url": stub.base_url,
                                "token_file": "audit.token"},
            "expected_pep_id": h.PEP}
        (self.dir / "intent.json").write_text(intent_text or json.dumps(h.intent().to_dict()))
        (self.dir / "context.json").write_text(ctx_text or json.dumps(ctx))
        (self.dir / "sources.json").write_text(json.dumps(src))
        return ["verify", "--intent", str(self.dir / "intent.json"), "--context", str(self.dir / "context.json"),
                "--sources", str(self.dir / "sources.json")]

    def call(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_fetches_grants_itself(self):
        # AA-058: an honest authorization server records the call the allow was counted for
        with StubAudit([h.record()], grants=[h.grant()], decisions=[by_id()], events=h.counted([by_id()])) as stub:
            code, out, err = self.call(self.argv(stub))
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual({r["status"] for r in report["outcome"]["results"]}, {"verified"})
            self.assertEqual(report["authorization"]["conclusion"], "within_authority")
            self.assertTrue(any(r["path"] == "/audit/grants" for r in stub.requests))
        self.assertNotIn(CLIENT_SECRET, out + err)

    def test_fa_cli_without_a_grant_source_or_expected_pep_verifies_nothing_bound(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[by_id()]) as stub:
            sources = {"sources": [{"source_id": h.SOURCE, "type": "http_audit", "base_url": stub.base_url,
                                    "token_file": "audit.token"}]}
            code, out, _ = self.call(self.argv(stub, sources=sources))
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual({r["reason_code"] for r in report["outcome"]["results"]}, {"grants_not_established"})
        self.assertEqual(report["authorization"]["conclusion"], NE)

    def test_fa_deep_context_is_refused_with_exit_2(self):
        """Review D03: used to exit 1 with a traceback."""
        dec = json.dumps(by_id().to_dict()).replace('"type": "purchase_order"', '"type": "purchase_order", "x": ' + DEEP)
        ctx = ('{"task_id":"%s","decisions":{"records":[%s],"complete":true},"observations":[],'
               '"started_at":"%s","completed_at":"%s"}' % (h.TASK, dec, h.T_NOT_BEFORE, h.T_COMPLETED))
        with StubAudit([h.record()], grants=[h.grant()], decisions=[by_id()]) as stub:
            code, out, err = self.call(self.argv(stub, ctx_text=ctx))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("input refused", err)
        self.assertNotIn("Traceback", err)

    def test_fa_deep_or_oversized_intent_is_refused_with_exit_2(self):
        deep_intent = json.dumps(h.intent().to_dict()).replace('"acceptance_criteria"', '"parameters": {"x": %s}, '
                                                               '"acceptance_criteria"' % DEEP)
        big = json.dumps(dict(h.intent().to_dict(), summary="x" * 20_000_000))
        with StubAudit([h.record()], grants=[h.grant()], decisions=[by_id()]) as stub:
            for text in (deep_intent, big):
                code, out, err = self.call(self.argv(stub, intent_text=text))
                self.assertEqual((code, out), (2, ""))
                self.assertNotIn("Traceback", err)

    def test_internal_error_in_the_cli_is_a_report_not_a_traceback(self):
        with StubAudit([h.record()], grants=[h.grant()], decisions=[by_id()]) as stub, \
                mock.patch("aa_verifier.engine.evaluate_criterion", side_effect=RecursionError("deep")):
            code, out, err = self.call(self.argv(stub))
        self.assertEqual(code, 0)
        self.assertEqual({r["reason_code"] for r in json.loads(out)["outcome"]["results"]}, {"verifier_internal_error"})


if __name__ == "__main__":
    unittest.main()
