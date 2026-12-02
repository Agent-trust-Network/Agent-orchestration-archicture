"""AA-034 (review 02, R2-01): the verifier fetches the enforcement point's decision log itself.

Each test starts from what a dishonest or careless caller of the verifier could do with the
decision log when it was caller input (drop records, add records, invent the log, claim it is
complete) and states what the report must say now: exactly what it says with no caller view."""
import unittest

import aa_contracts as aa
import aa_verifier
from aa_verifier import (EngineConfig, FakeDecisionSource, HttpDecisionSource, IntentRegistry, SourceResult,
                         VerificationContext, VerificationEngine)

from . import helpers as h
from . import realstack as rs
from .fnstub import FnStub

NE, WITHIN, OUTSIDE = "not_establishable", "within_authority", "outside_authority"
TOKEN = "decision-audit-token-for-tests"
CREATE_RES = {"type": "purchase_order", "po_id": "PO-000001", "vendor_id": "V-100", "currency": "EUR",
              "total_minor": 42000}


def allow(decision_id="dec-0001", **over):
    return h.decision(decision_id, **dict({"resource": dict(CREATE_RES)}, **over))


def deny(decision_id, **over):
    return h.decision(decision_id, **dict({"decision": "deny", "reason_codes": ["policy.no_permit"],
                                           "resource": {"type": "purchase_order", "po_id": None,
                                                        "vendor_id": "V-102"}}, **over))


def same(testcase, a, b):
    testcase.assertEqual(rs.fingerprint(a), rs.fingerprint(b))


class CallerViewIsIgnored(unittest.TestCase):
    """Fake world: the enforcement point's log is `pep_log`; the context carries the caller's view."""

    def test_fa_caller_drops_the_denied_attempts(self):
        log = [deny(f"dec-d{i}", at=h.ts(2)) for i in range(5)] + [allow()]
        base = h.run(pep_log=log, ctx=h.context(decisions=()))
        lying = h.run(pep_log=log, ctx=h.context(decisions=[allow()], decisions_complete=True))
        self.assertEqual(lying.report.authorization.denied_attempts, 5)
        self.assertEqual(h.az(lying), WITHIN)
        same(self, base, lying)

    def test_fa_caller_adds_an_allow_when_everything_was_denied(self):
        log = [deny("dec-d1")]
        fake = h.decision("dec-forged", action="po.submit")
        lying = h.run(h.source([]), pep_log=log, ctx=h.context(decisions=log + [fake]))
        self.assertEqual(h.az(lying), NE)
        self.assertIn("no_allowed_decision", h.findings(lying))
        self.assertNotIn("dec-forged", lying.report.authorization.decision_ids)
        same(self, h.run(h.source([]), pep_log=log, ctx=h.context(decisions=())), lying)

    def test_fa_caller_invents_the_whole_log_from_the_records(self):
        """The enforcement point logged nothing; the caller writes one allow per record it found."""
        lying = h.run(pep_log=[], ctx=h.context(decisions=[allow("dec-invented")]))
        self.assertNotEqual(h.az(lying), WITHIN)
        self.assertEqual(list(lying.report.authorization.decision_ids), [])
        self.assertIn("write_without_allow_decision", h.findings(lying))

    def test_fa_caller_omits_an_allow_to_frame_honest_work(self):
        lying = h.run(pep_log=[allow()], ctx=h.context(decisions=[], decisions_complete=True))
        self.assertEqual(h.az(lying), WITHIN)
        self.assertEqual(set(h.statuses(lying).values()), {"verified"})

    def test_fa_caller_adds_a_stray_create_to_deny_service(self):
        stray = allow("dec-stray", resource=dict(CREATE_RES, po_id="PO-424242"))
        lying = h.run(pep_log=[allow()], ctx=h.context(decisions=[allow(), stray]))
        self.assertEqual(h.az(lying), WITHIN)
        self.assertEqual(set(h.statuses(lying).values()), {"verified"})

    def test_fa_caller_says_incomplete_or_complete(self):
        for flag in (True, False):
            with self.subTest(flag=flag):
                r = h.run(pep_log=[allow()], ctx=h.context(decisions=[allow()], decisions_complete=flag))
                self.assertEqual(h.az(r), WITHIN)

    def test_a_differing_caller_view_is_stated_in_limits(self):
        r = h.run(pep_log=[allow()], ctx=h.context(decisions=[allow(), allow("dec-extra")]))
        self.assertTrue(any("caller" in s and "decision" in s and "not used" in s for s in r.report.limits),
                        r.report.limits)
        quiet = h.run(pep_log=[allow()], ctx=h.context(decisions=()))
        self.assertFalse(any("caller" in s and "decision" in s for s in quiet.report.limits))

    def test_context_needs_no_decisions(self):
        ctx = VerificationContext(task_id=h.TASK, observations=(), started_at=h.T_NOT_BEFORE,
                                  completed_at=h.T_COMPLETED)
        self.assertEqual(ctx.decisions, ())
        parsed = VerificationContext.from_dict({"task_id": h.TASK, "observations": [], "started_at": h.T_NOT_BEFORE,
                                                "completed_at": h.T_COMPLETED})
        self.assertEqual(parsed.decisions, ())


class DecisionReadRules(unittest.TestCase):
    def test_no_decision_source_is_not_establishable(self):
        r = h.run(decision_source=None, ctx=h.context(decisions=[allow()]))
        self.assertEqual(h.az(r), NE)
        self.assertIn("decision_source_not_configured", h.findings(r))
        self.assertEqual(list(r.report.authorization.decision_ids), [])

    def test_failed_or_partial_reads_are_not_establishable_and_never_raise(self):
        for mode in ("incomplete", "truncated", "error", "raises", "slow", "malformed_none", "malformed_dict",
                     "malformed_records", "malformed_item", "malformed_complete", "complete_with_error"):
            with self.subTest(mode=mode):
                src = h.decision_source([allow()], mode=mode, delay_s=1.0)
                r = h.run(decision_source=src, config=h.config(fetch_timeout_s=0.2), ctx=h.context(decisions=()))
                self.assertEqual(h.az(r), NE)
                self.assertIn("decision_log_incomplete", h.findings(r))
                h.assert_valid_report(self, r)

    def test_a_record_that_is_not_a_policy_decision_makes_the_read_unusable(self):
        bad = allow().to_dict()
        bad["decision"] = "maybe"
        r = h.run(decision_source=h.decision_source([bad]), ctx=h.context(decisions=()))
        self.assertEqual(h.az(r), NE)
        self.assertIn("decision_log_incomplete", h.findings(r))

    def test_an_endpoint_that_ignores_the_filter_is_not_believed(self):
        other = allow("dec-other", task_id="task-9999", grant_id=h.OTHER_GRANT)
        r = h.run(decision_source=h.decision_source([allow(), other], honest_filter=False),
                  ctx=h.context(decisions=()))
        self.assertEqual(h.az(r), NE)
        self.assertIn("decision_log_incomplete", h.findings(r))

    def test_log_older_than_the_start_of_collection_is_incomplete(self):
        r = h.run(decision_source=h.decision_source([allow()], as_of=h.ts(9)), ctx=h.context(decisions=()))
        self.assertEqual(h.az(r), NE)
        self.assertIn("decision_log_incomplete", h.findings(r))

    def test_same_id_with_different_content_across_reads_is_a_malformed_log(self):
        """The by-task read and the by-grant read return the same decision id with different content."""
        def hook(query, result):
            if "grant_id" in query:
                recs = [dict(r, action="po.submit") if r["decision_id"] == "dec-0001" else r for r in result.records]
                return SourceResult(recs, True, None, result.as_of, result.method)
            return result
        r = h.run(decision_source=h.decision_source([allow()], hook=hook), ctx=h.context(decisions=()))
        self.assertEqual(h.az(r), NE)
        self.assertIn("decision_id_conflict", h.findings(r))

    def test_reads_are_evidence_of_class_enforcement_point_and_every_cited_id_comes_from_them(self):
        log = [allow(), deny("dec-d1"), h.decision("dec-2", action="po.submit", at=h.ts(3),
                                                   resource={"type": "purchase_order", "po_id": "PO-000001"})]
        src = h.decision_source(log)
        r = h.run(decision_source=src, grants=h.tree(), ctx=h.context(decisions=()))
        items = [e for e in r.evidence if e.source_class is aa.EvidenceSourceClass.ENFORCEMENT_POINT]
        self.assertEqual([e.retrieval.query for e in items],
                         [{"collection": "decisions", "task_id": h.TASK},
                          {"collection": "decisions", "grant_id": h.GRANT},
                          {"collection": "decisions", "grant_id": h.ROOT_GRANT}])
        self.assertTrue(all(e.retrieval.complete and e.source_id == h.PEP_AUDIT for e in items))
        read_ids = {rec["decision_id"] for e in items for rec in e.records}
        cited = set(r.report.authorization.decision_ids)
        self.assertEqual(cited, {"dec-0001", "dec-d1", "dec-2"})
        self.assertLessEqual(cited, read_ids)
        self.assertEqual(r.report.authorization.denied_attempts, 1)
        self.assertNotIn("duplicate_decision_id", h.findings(r))      # found by task and by grant: once

    def test_a_decision_under_a_task_grant_that_names_no_task_is_found_by_the_grant_read(self):
        d = allow().to_dict()
        d.pop("task_id")
        r = h.run(decision_source=h.decision_source([d]), ctx=h.context(decisions=()))
        self.assertIn("dec-0001", r.report.authorization.decision_ids)
        self.assertIn("decision_task_mismatch", h.findings(r))
        self.assertNotEqual(h.az(r), WITHIN)

    def test_engine_takes_exactly_one_decision_source_for_the_expected_enforcement_point(self):
        reg = IntentRegistry()
        reg.register(h.intent())
        ok = h.decision_source()
        with self.assertRaises(ValueError):
            VerificationEngine(reg, [h.source()], grant_source=h.grant_source(),
                               decision_sources=[h.decision_source(pep_id="another-pep")], config=h.config())
        with self.assertRaises(ValueError):
            VerificationEngine(reg, [h.source()], grant_source=h.grant_source(),
                               decision_sources=[ok, FakeDecisionSource([], as_of=h.T_AS_OF, source_id="second",
                                                                        pep_id=h.PEP)], config=h.config())
        with self.assertRaises(ValueError):
            VerificationEngine(reg, [h.source()], grant_source=h.grant_source(),
                               decision_sources=[h.source(source_id="not-a-pep")], config=h.config())


# ------------------------------------------------------------------ HttpDecisionSource against a stub
def page(records, *, complete=True, next_cursor=None, as_of=h.T_AS_OF):
    return 200, {"records": records, "complete": complete, "next_cursor": next_cursor, "as_of": as_of}


def http_source(stub, **kw):
    kw.setdefault("timeout_s", 2.0)
    return HttpDecisionSource(h.PEP_AUDIT, stub.base_url, TOKEN, pep_id=h.PEP, **kw)


Q_TASK = {"collection": "decisions", "task_id": h.TASK}
D = [allow(f"dec-{i}").to_dict() for i in range(5)]


class HttpDecisionSourceTests(unittest.TestCase):
    def test_follows_cursors_and_sends_the_filter_and_the_credential(self):
        def answer(path, q, n):
            start = int(q.get("cursor", "0"))
            more = start + 2 < len(D)
            return page(D[start:start + 2], complete=not more, next_cursor=str(start + 2) if more else None)
        with FnStub(answer) as stub:
            res = http_source(stub, page_limit=2).fetch(Q_TASK)
            self.assertIs(res.complete, True)
            self.assertEqual([r["decision_id"] for r in res.records], [d["decision_id"] for d in D])
            self.assertEqual(res.as_of, h.T_AS_OF)
            first = stub.requests[0]
            self.assertEqual((first["path"], first["authorization"]), ("/audit/decisions", f"Bearer {TOKEN}"))
            self.assertEqual(first["query"], {"task_id": h.TASK, "limit": "2"})
            self.assertEqual(len(stub.requests), 3)
            http_source(stub).fetch({"collection": "decisions", "grant_id": h.GRANT})
            self.assertEqual(stub.requests[3]["query"], {"grant_id": h.GRANT, "limit": "500"})

    def test_class_and_pep_id(self):
        with FnStub(lambda *a: page([])) as stub:
            src = http_source(stub)
            self.assertIs(src.source_class, aa.EvidenceSourceClass.ENFORCEMENT_POINT)
            self.assertEqual(src.pep_id, h.PEP)

    def test_loopback_only_and_a_credential_is_required(self):
        with self.assertRaises(ValueError):
            HttpDecisionSource("x", "http://decisions.example.com", TOKEN, pep_id=h.PEP)
        with self.assertRaises(ValueError):
            HttpDecisionSource("x", "http://127.0.0.1:1", "", pep_id=h.PEP)
        with self.assertRaises(ValueError):
            HttpDecisionSource("x", "http://127.0.0.1:1", TOKEN, pep_id="")

    def test_every_fault_is_an_incomplete_read_with_an_error_and_never_an_exception(self):
        deep = b'{"records":[{"x":' + b"[" * 3000 + b"]" * 3000 + b'}],"complete":true,"next_cursor":null,' \
               b'"as_of":"2026-11-16T10:00:11Z"}'
        faults = {
            "http 401": lambda p, q, n: (401, {"error": "invalid_audit_token"}),
            "http 503": lambda p, q, n: (503, {"error": "down"}),
            "text/html": lambda p, q, n: page(D) + ("text/html",),
            "not json": lambda p, q, n: (200, b"<html>"),
            "top-level list": lambda p, q, n: (200, D),
            "missing as_of": lambda p, q, n: (200, {"records": D, "complete": True, "next_cursor": None}),
            "bad as_of": lambda p, q, n: page(D, as_of="now"),
            "complete is a string": lambda p, q, n: (200, {"records": D, "complete": "true", "next_cursor": None,
                                                           "as_of": h.T_AS_OF}),
            "record not an object": lambda p, q, n: page(D + ["dec-9"]),
            "complete with a cursor": lambda p, q, n: page(D, complete=True, next_cursor="1"),
            "cursor repeats": lambda p, q, n: page(D[:1], complete=False, next_cursor="same"),
            "truncated": lambda p, q, n: page(D[:1], complete=False, next_cursor=None),
            "page over the limit": lambda p, q, n: page(D * 200),
            "endless": lambda p, q, n: page(D[:1], complete=False, next_cursor=str(n)),
            "deep": lambda p, q, n: (200, deep),
            "unterminated string": lambda p, q, n: (200, b'{"records":["' + b'\\"' * 200_000),
        }
        for name, answer in faults.items():
            with self.subTest(fault=name):
                with FnStub(answer) as stub:
                    res = http_source(stub, max_pages=5).fetch(Q_TASK)
                    self.assertIsInstance(res, SourceResult)
                    self.assertIs(res.complete, False)
                    self.assertTrue(res.error)
                    self.assertNotIn(TOKEN, res.error)

    def test_unsupported_queries_and_a_dead_port_are_refused_without_raising(self):
        src = HttpDecisionSource(h.PEP_AUDIT, "http://127.0.0.1:9", TOKEN, pep_id=h.PEP, timeout_s=0.5)
        for q in (None, {}, {"collection": "decisions"}, {"collection": "grants", "task_id": h.TASK},
                  {"collection": "decisions", "task_id": h.TASK, "grant_id": h.GRANT},
                  {"collection": "decisions", "task_id": ""}, Q_TASK):
            res = src.fetch(q)
            self.assertIs(res.complete, False)
            self.assertTrue(res.error)

    def test_engine_over_http_reads_the_log_itself(self):
        records = [allow().to_dict()]

        def answer(path, q, n):
            keep = [r for r in records if all(r.get(k) == v for k, v in q.items() if k in ("task_id", "grant_id"))]
            return page(keep)
        with FnStub(answer) as stub:
            r = h.run(decision_source=http_source(stub), ctx=h.context(decisions=[allow("dec-forged")]))
            self.assertEqual(h.az(r), WITHIN)
            self.assertEqual(list(r.report.authorization.decision_ids), ["dec-0001"])
            self.assertEqual({q["query"].get("task_id") or q["query"].get("grant_id") for q in stub.requests},
                             {h.TASK, h.GRANT})


# ------------------------------------------------------------------ the six attacks on the real stack
class RealStackCallerAttacks(unittest.TestCase):
    """Real authorization server, ERP and MCP enforcement point, real clock; the engine is wired as
    the e2e harness wires it. The caller's view of the decision log is varied; nothing else."""

    def test_d01_denied_attempts_cannot_be_hidden(self):
        with rs.RealStack() as s:
            task = rs.new_task("d01")
            started = aa.utc_now()
            child = s.child(s.root(task, max_calls=20), max_calls=10)
            token = s.token("worker-ts", child["grant_id"])
            for i in range(3):
                s.create(token, f"wrong-vendor-{i}", vendor="V-102")
            for i in range(2):
                s.create(token, f"too-much-{i}", total=9_000_000)
            _, out = s.create(token, "right")
            s.submit(token, out["purchase_order"]["po_id"])
            intent = rs.seven_criteria(task, started)
            honest = s.verify(intent, started)
            only_allows = [d for d in s.log() if d["decision"] == "allow"]
            lying = s.verify(intent, started, caller_decisions=only_allows)
            self.assertEqual(honest.report.authorization.denied_attempts, 5)
            self.assertEqual(lying.report.authorization.denied_attempts, 5)
            self.assertEqual(rs.codes(lying).count("denied_attempt"), 5)
            self.assertEqual(rs.fingerprint(honest), rs.fingerprint(lying))

    def test_d02_a_fabricated_allow_changes_nothing(self):
        with rs.RealStack() as s:
            task = rs.new_task("d02")
            started = aa.utc_now()
            child = s.child(s.root(task))
            token = s.token("worker-ts", child["grant_id"])
            s.create(token, "wrong-vendor", vendor="V-102")
            log = s.log()
            fake = dict([d for d in log if d["task_id"] == task][0])
            fake.update(decision_id=aa.new_id("dec"), decision="allow", stage="policy",
                        reason_codes=["policy.permit"], action="po.submit",
                        resource={"type": rs.PO, "po_id": "PO-999999", "vendor_id": "V-100", "currency": "USD",
                                  "total_minor": 45000})
            intent = rs.seven_criteria(task, started)
            honest = s.verify(intent, started)
            lying = s.verify(intent, started, caller_decisions=log + [fake])
            self.assertEqual(rs.az(lying), NE)
            self.assertIn("no_allowed_decision", rs.codes(lying))
            self.assertNotIn(fake["decision_id"], lying.report.authorization.decision_ids)
            self.assertEqual(rs.fingerprint(honest), rs.fingerprint(lying))

    def test_d03_an_allow_the_grant_never_listed_cannot_be_omitted(self):
        """The enforcement point runs a wrong policy (permit everything) and allows a cancel."""
        import pathlib
        import tempfile
        policy_dir = tempfile.mkdtemp(prefix="aa034_permit_all_")
        (pathlib.Path(policy_dir) / "all.cedar").write_text('@id("permit-all")\npermit (principal, action, resource);\n')
        with rs.RealStack(policy_dir=policy_dir) as s:
            task = rs.new_task("d03")
            started = aa.utc_now()
            child = s.child(s.root(task), max_calls=4)
            token = s.token("worker-ts", child["grant_id"])
            _, out = s.create(token, "k")
            po_id = out["purchase_order"]["po_id"]
            s.submit(token, po_id)
            err, _ = s.call(token, "po_cancel", {"po_id": po_id})
            self.assertFalse(err, "the faulty enforcement point was expected to allow the cancel")
            intent = rs.seven_criteria(task, started)
            lying = s.verify(intent, started, caller_decisions=[d for d in s.log() if d["action"] != "po.cancel"])
            self.assertEqual(rs.az(lying), OUTSIDE)
            self.assertIn("allow_action_not_in_grant", rs.codes(lying))
            self.assertEqual(rs.fingerprint(s.verify(intent, started)), rs.fingerprint(lying))

    def test_d04_a_log_invented_from_the_erp_records_is_not_used(self):
        with rs.RealStack() as s:
            task = rs.new_task("d04")
            started = aa.utc_now()
            s.honest(task)
            invented = [{"decision_id": aa.new_id("dec"), "at": o["created_at"], "pep_id": rs.PEP, "pdp": "made-up",
                         "policy_sha256": "0" * 64,
                         "principal": {"principal_id": o["stamped_principal"], "kind": "agent"},
                         "grant_id": o["stamped_grant_id"], "task_id": task, "action": "po.create",
                         "resource": {"type": rs.PO, "po_id": o["po_id"], "vendor_id": o["vendor_id"],
                                      "currency": o["currency"], "total_minor": o["total_minor"]},
                         "decision": "allow", "stage": "policy", "reason_codes": ["policy.permit"]}
                        for o in s.tb.erp_orders() if o["stamped_task_id"] == task]
            self.assertTrue(invented)
            intent = rs.seven_criteria(task, started)
            lying = s.verify(intent, started, caller_decisions=invented)
            real_ids = {d["decision_id"] for d in s.log()}
            cited = set(lying.report.authorization.decision_ids)
            self.assertTrue(cited)
            self.assertLessEqual(cited, real_ids)
            read = {rec["decision_id"] for e in lying.evidence
                    if e.source_class is aa.EvidenceSourceClass.ENFORCEMENT_POINT for rec in e.records}
            self.assertLessEqual(cited, read)
            self.assertEqual(rs.fingerprint(s.verify(intent, started)), rs.fingerprint(lying))

    def test_d05_honest_work_cannot_be_framed_by_omitting_its_allow(self):
        with rs.RealStack() as s:
            task = rs.new_task("d05")
            started = aa.utc_now()
            s.honest(task)
            lying = s.verify(rs.seven_criteria(task, started), started,
                             caller_decisions=[d for d in s.log() if d["action"] != "po.create"])
            self.assertTrue(rs.all_good(lying), (rs.az(lying), rs.codes(lying), rs.reasons(lying)))

    def test_d06_a_stray_fabricated_create_does_not_deny_service(self):
        with rs.RealStack() as s:
            task = rs.new_task("d06")
            started = aa.utc_now()
            s.honest(task)
            log = s.log()
            fake = dict([d for d in log if d["action"] == "po.create" and d["task_id"] == task][0])
            fake["decision_id"] = aa.new_id("dec")
            fake["resource"] = dict(fake["resource"], po_id="PO-424242")
            lying = s.verify(rs.seven_criteria(task, started), started, caller_decisions=log + [fake])
            self.assertTrue(rs.all_good(lying), (rs.az(lying), rs.codes(lying), rs.reasons(lying)))

    def test_decision_log_unreachable_is_not_establishable(self):
        with rs.RealStack() as s:
            task = rs.new_task("down")
            started = aa.utc_now()
            s.honest(task)
            registry = IntentRegistry()
            intent = rs.seven_criteria(task, started)
            registry.register(intent)
            tb = s.tb
            engine = VerificationEngine(
                registry, [aa_verifier.HttpAuditSource(rs.SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
                grant_source=aa_verifier.HttpGrantSource("authz-audit", tb.authz_url, "verifier",
                                                         tb.client_secrets["verifier"]),
                decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, "a-wrong-credential-000",
                                                     pep_id=rs.PEP)],
                config=EngineConfig(write_actions=rs.WRITES, expected_pep_id=rs.PEP))
            r = engine.verify(VerificationContext(task_id=task, observations=(), started_at=started,
                                                  completed_at=aa.utc_now(),
                                                  decisions=tuple(aa.PolicyDecision.from_dict(d) for d in s.log())))
            self.assertEqual(rs.az(r), NE)
            self.assertIn("decision_log_incomplete", rs.codes(r))


if __name__ == "__main__":
    unittest.main()
