"""The subset validator, against the real schema file and against small synthetic schemas."""
import json
import unittest

from . import SCHEMA_PATH

import aa_contracts as aa
from aa_contracts import schema as s


def mini(defn, **more_defs):
    return {"$defs": {"T": defn, **more_defs}}


class RealSchema(unittest.TestCase):
    def test_schema_file_uses_only_supported_keywords(self):
        s.check_schema_supported(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))

    def test_default_schema_is_the_normative_file(self):
        self.assertEqual(s.load_schema(), json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
        self.assertEqual(s.SCHEMA_PATH.resolve(), SCHEMA_PATH.resolve())

    def test_unknown_def(self):
        with self.assertRaises(aa.ContractError):
            aa.validate({}, "Nope")

    def test_timestamp_def(self):
        aa.validate("2026-11-16T10:00:00Z", "Timestamp")
        for bad in ("2026-11-16", 5, None, "2026-11-16T10:00:00+01:00"):
            with self.subTest(bad=bad), self.assertRaises(aa.ContractError):
                aa.validate(bad, "Timestamp")

    def test_error_path(self):
        with self.assertRaises(aa.ContractError) as cm:
            aa.validate({"collection": "c", "match": {"k": []}}, "Selector")
        self.assertEqual(cm.exception.path, "/match/k")

    def test_instance_must_be_json(self):
        with self.assertRaises(aa.ContractError):
            aa.validate({"criterion_id": "c", "status": "verified", "reason_code": "r", "scope": "s",
                         "evidence_ids": [], "observed": float("inf")}, "CriterionResult")


class Keywords(unittest.TestCase):
    def ok(self, inst, defn, **more):
        aa.validate(inst, "T", schema=mini(defn, **more))

    def bad(self, inst, defn, **more):
        with self.assertRaises(aa.ContractError):
            aa.validate(inst, "T", schema=mini(defn, **more))

    def test_type(self):
        cases = {
            "string": (["a", ""], [1, None, True, [], {}]),
            "number": ([1, 1.5, -2, 0], ["1", True, None]),
            "integer": ([1, 0, -3, 2.0], [1.5, True, "1", None]),
            "boolean": ([True, False], [0, 1, "true", None]),
            "null": ([None], [0, "", False]),
            "object": ([{}, {"a": 1}], [[], "x", None]),
            "array": ([[], [1]], [{}, "x", None]),
        }
        for t, (good, wrong) in cases.items():
            for v in good:
                with self.subTest(t=t, v=v):
                    self.ok(v, {"type": t})
            for v in wrong:
                with self.subTest(t=t, v=v):
                    self.bad(v, {"type": t})

    def test_type_array(self):
        d = {"type": ["string", "null"]}
        self.ok("a", d)
        self.ok(None, d)
        self.bad(1, d)
        self.bad(False, d)

    def test_enum_is_type_aware(self):
        self.ok("a", {"enum": ["a", "b"]})
        self.bad("c", {"enum": ["a", "b"]})
        self.bad(True, {"enum": [1]})
        self.bad(1, {"enum": [True]})
        self.ok(1.0, {"enum": [1]})
        self.bad(["a"], {"enum": ["a"]})

    def test_object_keywords(self):
        d = {"type": "object", "required": ["a"], "additionalProperties": False,
             "properties": {"a": {"type": "string"}, "b": {"type": "integer", "minimum": 1}}}
        self.ok({"a": "x"}, d)
        self.ok({"a": "x", "b": 1}, d)
        self.bad({}, d)
        self.bad({"a": "x", "c": 1}, d)
        self.bad({"a": "x", "b": 0}, d)
        self.bad({"a": 1}, d)

    def test_additional_properties_schema_and_default_open(self):
        d = {"type": "object", "additionalProperties": {"type": ["string", "number"]}}
        self.ok({"x": "a", "y": 2}, d)
        self.bad({"x": None}, d)
        self.ok({"anything": [1]}, {"type": "object", "properties": {"a": {"type": "string"}}})

    def test_items_min_items_minimum(self):
        d = {"type": "array", "minItems": 1, "items": {"type": "integer", "minimum": 0}}
        self.ok([0, 5], d)
        self.bad([], d)
        self.bad([0, -1], d)
        self.bad([0, "1"], d)

    def test_ref_and_format_and_ignored_annotations(self):
        ts = {"type": "string", "format": "date-time"}
        self.ok("2026-11-16T10:00:00.5Z", {"$ref": "#/$defs/Ts"}, Ts=ts)
        self.bad("nope", {"$ref": "#/$defs/Ts"}, Ts=ts)
        # format only constrains strings
        self.ok(None, {"type": ["string", "null"], "format": "date-time"})
        self.bad("nope", {"type": ["string", "null"], "format": "date-time"})
        self.ok(False, {"type": "boolean", "default": True, "description": "ignored"})
        self.ok({"anything": 1}, {"description": "no constraints at all"})

    def test_unsupported_keywords_fail_loudly(self):
        for defn in ({"type": "string", "pattern": "^a"}, {"oneOf": [{"type": "string"}]},
                     {"type": "string", "format": "uuid"}, {"type": "decimal"},
                     {"$ref": "other.json#/x"}, {"type": "object", "properties": {"a": {"maxLength": 3}}},
                     {"$ref": "#/$defs/Missing"}):
            with self.subTest(defn=defn), self.assertRaises(aa.ContractError):
                aa.validate("a", "T", schema=mini(defn))


if __name__ == "__main__":
    unittest.main()
