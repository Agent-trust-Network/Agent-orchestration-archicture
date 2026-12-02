"""Strictness of from_dict, error paths, optional/null handling, Criterion cross-field rules."""
import unittest

from . import FIXTURES

import aa_contracts as aa


def fx(name):
    return aa.parse_json((FIXTURES / "valid" / f"{name}.json").read_bytes())


def crit(kind, **kw):
    return {"criterion_id": "c", "kind": kind, "source_id": "erp-audit",
            "selector": {"collection": "purchase_orders"}, **kw}


class ErrorPaths(unittest.TestCase):
    def assertRejects(self, cls, data, path):
        with self.assertRaises(aa.ContractError) as cm:
            cls.from_dict(data)
        self.assertEqual(cm.exception.path, path, str(cm.exception))
        self.assertIn(path or "(root)", str(cm.exception))
        return cm.exception

    def test_contract_error_is_the_only_exception_type(self):
        self.assertTrue(issubclass(aa.ContractError, ValueError))
        for junk in (None, 1, "x", [], [{}], {"principal_id": []}, {1: 2}, {"kind": {}}):
            with self.subTest(junk=junk):
                with self.assertRaises(aa.ContractError):
                    aa.Principal.from_dict(junk)

    def test_unknown_missing_type_enum(self):
        self.assertRejects(aa.Principal, {"principal_id": "a", "kind": "agent", "x": 1}, "/x")
        self.assertRejects(aa.Principal, {"principal_id": "a"}, "/kind")
        self.assertRejects(aa.Principal, {"principal_id": 1, "kind": "agent"}, "/principal_id")
        self.assertRejects(aa.Principal, {"principal_id": "a", "kind": "Agent"}, "/kind")
        self.assertRejects(aa.Principal, {"principal_id": "a", "kind": 1}, "/kind")
        self.assertRejects(aa.Principal, {"principal_id": "a", "kind": "agent", "issuer": None}, "/issuer")
        self.assertRejects(aa.Principal, [], "")

    def test_nested_paths(self):
        t = fx("TaskIntent")
        t["acceptance_criteria"][0]["selector"]["match"]["k"] = [1]
        self.assertRejects(aa.TaskIntent, t, "/acceptance_criteria/0/selector/match/k")
        t = fx("TaskIntent")
        t["requester"]["kind"] = "robot"
        self.assertRejects(aa.TaskIntent, t, "/requester/kind")
        e = fx("EvidenceItem")
        e["records"].append("PO-8")
        self.assertRejects(aa.EvidenceItem, e, "/records/1")
        r = fx("AssuranceReport")
        r["protocol"]["checks"][1]["result"] = "ok"
        self.assertRejects(aa.AssuranceReport, r, "/protocol/checks/1/result")

    def test_path_escapes_json_pointer_tokens(self):
        e = self.assertRejects(aa.Principal, {"principal_id": "a", "kind": "agent", "a/b~c": 1}, "/a~1b~0c")
        self.assertIn("unknown", str(e))

    def test_bool_is_not_a_number_and_number_is_not_a_bool(self):
        g = fx("DelegationGrant")
        g["max_calls"] = True
        self.assertRejects(aa.DelegationGrant, g, "/max_calls")
        g = fx("DelegationGrant")
        g["requires_approval"] = 1
        self.assertRejects(aa.DelegationGrant, g, "/requires_approval")
        self.assertRejects(aa.Criterion, crit("field_in_range", field="a", min=True), "/min")

    def test_timestamps(self):
        for bad in ("2026-11-16", "2026-11-16T10:00:00", "2026-11-16 10:00:00Z", "2026-11-16T10:00:00+01:00",
                    "2026-13-01T00:00:00Z", "2026-11-16T24:00:00Z", "2026-11-16T10:00:00Z\n", 1763287200, None,
                    "2026-11-16t10:00:00z", "2026-11-16T10:00:00-00:00", "٢٠٢٦-11-16T10:00:00Z"):
            with self.subTest(bad=bad):
                t = fx("TaskIntent")
                t["created_at"] = bad
                self.assertRejects(aa.TaskIntent, t, "/created_at")
        g = fx("DelegationGrant")
        g["revoked_at"] = "soon"
        self.assertRejects(aa.DelegationGrant, g, "/revoked_at")

    def test_free_form_objects_must_be_json(self):
        o = fx("ExecutionObservation")
        o["data"] = {"x": {"y": [float("nan")]}}
        self.assertRejects(aa.ExecutionObservation, o, "/data/x/y/0")
        o["data"] = {"x": b"bytes"}
        self.assertRejects(aa.ExecutionObservation, o, "/data/x")
        o["data"] = {1: "int key"}
        with self.assertRaises(aa.ContractError):
            aa.ExecutionObservation.from_dict(o)

    def test_min_items_and_minimum(self):
        t = fx("TaskIntent")
        t["acceptance_criteria"] = []
        self.assertRejects(aa.TaskIntent, t, "/acceptance_criteria")
        self.assertRejects(aa.Criterion, crit("count_equals", expected_count=-1), "/expected_count")


class OptionalAndNull(unittest.TestCase):
    def test_absent_optional_is_unset_and_not_emitted(self):
        p = aa.Principal.from_dict({"principal_id": "a", "kind": "service"})
        self.assertIs(p.issuer, aa.UNSET)
        self.assertFalse(aa.UNSET)
        self.assertEqual(repr(aa.UNSET), "UNSET")
        self.assertEqual(p.to_dict(), {"principal_id": "a", "kind": "service"})

    def test_explicit_null_survives_where_schema_allows_it(self):
        g = fx("DelegationGrant")
        self.assertIsNone(g["revoked_at"])
        grant = aa.DelegationGrant.from_dict(g)
        self.assertIsNone(grant.revoked_at)
        self.assertIn("revoked_at", grant.to_dict())
        del g["revoked_at"]
        grant = aa.DelegationGrant.from_dict(g)
        self.assertIs(grant.revoked_at, aa.UNSET)
        self.assertNotIn("revoked_at", grant.to_dict())

    def test_expected_null_is_distinct_from_absent(self):
        c = aa.Criterion.from_dict(crit("field_equals", field="cancelled_by", expected=None))
        self.assertIsNone(c.expected)
        self.assertEqual(c.to_dict()["expected"], None)
        r = aa.CriterionResult.from_dict(fx("CriterionResult.observed_null"))
        self.assertIsNone(r.observed)
        self.assertIs(aa.CriterionResult.from_dict(fx("CriterionResult.minimal")).observed, aa.UNSET)

    def test_schema_defaults_are_not_materialised_but_are_available(self):
        s = aa.Selector.from_dict({"collection": "purchase_orders"})
        self.assertIs(s.bound_to_grant, aa.UNSET)
        self.assertIs(s.effective_bound_to_grant, True)
        self.assertEqual(s.to_dict(), {"collection": "purchase_orders"})
        self.assertIs(aa.Selector.from_dict({"collection": "c", "bound_to_grant": False}).effective_bound_to_grant, False)
        g = fx("DelegationGrant.root_revoked")
        self.assertIs(aa.DelegationGrant.from_dict(g).effective_requires_approval, False)

    def test_enums_are_str_enums(self):
        import enum
        p = aa.Principal.from_dict({"principal_id": "a", "kind": "agent"})
        self.assertIsInstance(p.kind, enum.StrEnum)
        self.assertIs(p.kind, aa.PrincipalKind.AGENT)
        self.assertEqual(p.kind, "agent")

    def test_integral_float_in_integer_field_becomes_int(self):
        # the A2A protobuf quirk: 1 arrives as 1.0
        c = aa.Criterion.from_dict(crit("count_equals", expected_count=1.0))
        self.assertIs(type(c.expected_count), int)
        self.assertEqual(aa.canonical_json(c.to_dict()), aa.canonical_json(crit("count_equals", expected_count=1)))

    def test_to_dict_is_a_deep_copy(self):
        o = fx("ExecutionObservation")
        obs = aa.ExecutionObservation.from_dict(o)
        o["data"]["claimed_state"] = "tampered"
        d = obs.to_dict()
        d["data"]["claimed_state"] = "tampered again"
        self.assertEqual(obs.data["claimed_state"], "completed")

    def test_direct_construction_is_validated_too(self):
        p = aa.Principal(principal_id="a", kind="agent")
        self.assertIs(p.kind, aa.PrincipalKind.AGENT)
        with self.assertRaises(aa.ContractError):
            aa.Principal(principal_id="a", kind="robot")
        with self.assertRaises(aa.ContractError):
            aa.Criterion(criterion_id="c", kind="field_equals", source_id="s",
                         selector=aa.Selector(collection="c"), field="f")
        t = aa.TaskIntent(task_id="t", requester=p, created_at=aa.utc_now(),
                          acceptance_criteria=[aa.Criterion(criterion_id="c", kind="record_exists", source_id="s",
                                                            selector=aa.Selector(collection="c"))])
        self.assertIsInstance(t.acceptance_criteria, tuple)
        self.assertEqual(aa.TaskIntent.from_dict(t.to_dict()), t)


class CriterionCrossFieldRules(unittest.TestCase):
    OK = [
        crit("record_exists"), crit("record_absent"), crit("record_exists", description="label"),
        crit("count_equals", expected_count=0),
        crit("field_equals", field="f", expected="x"), crit("field_equals", field="f", expected=None),
        crit("field_equals", field="f", expected=False), crit("field_equals", field="f", expected=0),
        crit("field_in_range", field="f", min=1), crit("field_in_range", field="f", max=1),
        crit("field_in_range", field="f", min=1, max=1), crit("field_in_range", field="f", min=0.5, max=2),
        crit("field_in_set", field="f", allowed=["a"]), crit("field_in_set", field="f", allowed=[1, "a", 2.5]),
    ]
    BAD = [
        (crit("field_equals", field="f"), "/expected"),
        (crit("field_equals", expected=1), "/field"),
        (crit("field_equals", field="f", expected=1, allowed=[1]), "/allowed"),
        (crit("field_in_range", field="f"), ""),
        (crit("field_in_range", min=1), "/field"),
        (crit("field_in_range", field="f", min=2, max=1), "/min"),
        (crit("field_in_range", field="f", min=1, expected=1), "/expected"),
        (crit("field_in_set", field="f"), "/allowed"),
        (crit("field_in_set", field="f", allowed=[]), "/allowed"),
        (crit("field_in_set", allowed=["a"]), "/field"),
        (crit("count_equals"), "/expected_count"),
        (crit("count_equals", expected_count=1, field="f"), "/field"),
        (crit("count_equals", expected_count=1, expected=1), "/expected"),
        (crit("record_exists", field="f"), "/field"),
        (crit("record_exists", expected=None), "/expected"),
        (crit("record_exists", expected_count=1), "/expected_count"),
        (crit("record_absent", min=0), "/min"),
        (crit("record_absent", max=0), "/max"),
        (crit("record_absent", allowed=["a"]), "/allowed"),
    ]

    def test_accepts(self):
        for data in self.OK:
            with self.subTest(data=data):
                aa.validate(data, "Criterion")
                self.assertEqual(aa.Criterion.from_dict(data).to_dict(), data)

    def test_rejects_with_path_while_schema_accepts(self):
        for data, path in self.BAD:
            with self.subTest(data=data):
                aa.validate(data, "Criterion")  # the schema cannot express these
                with self.assertRaises(aa.ContractError) as cm:
                    aa.Criterion.from_dict(data)
                self.assertEqual(cm.exception.path, path, str(cm.exception))

    def test_path_is_prefixed_when_nested(self):
        t = fx("TaskIntent.minimal")
        t["acceptance_criteria"][0]["field"] = "f"
        with self.assertRaises(aa.ContractError) as cm:
            aa.TaskIntent.from_dict(t)
        self.assertEqual(cm.exception.path, "/acceptance_criteria/0/field")


if __name__ == "__main__":
    unittest.main()
