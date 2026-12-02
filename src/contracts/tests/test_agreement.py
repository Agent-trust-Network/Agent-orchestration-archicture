"""The dataclass layer and the schema validator must agree on every fixture."""
import dataclasses
import json
import unittest

from . import SCHEMA_PATH, fixture_files

import aa_contracts as aa
from aa_contracts import models

SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
RECORD_DEFS = sorted(set(SCHEMA["$defs"]) - {"Timestamp"})


def load(path):
    return aa.parse_json(path.read_bytes())


class EveryDefHasADataclass(unittest.TestCase):
    def test_def_types_cover_schema_exactly(self):
        self.assertEqual(sorted(aa.DEF_TYPES), RECORD_DEFS)

    def test_all_are_frozen_dataclasses(self):
        for name, cls in aa.DEF_TYPES.items():
            with self.subTest(name):
                self.assertEqual(cls.__name__, name)
                self.assertTrue(dataclasses.is_dataclass(cls))
                self.assertTrue(cls.__dataclass_params__.frozen)

    def test_instances_cannot_be_mutated(self):
        p = aa.Principal.from_dict({"principal_id": "a", "kind": "agent"})
        with self.assertRaises(dataclasses.FrozenInstanceError):
            p.kind = aa.PrincipalKind.HUMAN


class FixtureAgreement(unittest.TestCase):
    def test_every_def_has_valid_and_invalid_fixtures(self):
        valid = {d for d, _ in fixture_files("valid")}
        invalid = {d for d, _ in fixture_files("invalid")}
        self.assertEqual(sorted(valid), RECORD_DEFS)
        self.assertEqual(sorted(invalid), RECORD_DEFS)

    def test_valid_accepted_by_both_and_round_trips(self):
        n = 0
        for def_name, path in fixture_files("valid"):
            with self.subTest(path.name):
                data = load(path)
                aa.validate(data, def_name)
                obj = aa.DEF_TYPES[def_name].from_dict(data)
                out = obj.to_dict()
                self.assertEqual(out, data)
                # byte-level: same canonical form, so no key was added, dropped or retyped
                self.assertEqual(aa.canonical_json(out, allow_fractional=True),
                                 aa.canonical_json(data, allow_fractional=True))
                # the emitted dict is itself schema-valid and parses to an equal object
                aa.validate(out, def_name)
                self.assertEqual(aa.DEF_TYPES[def_name].from_dict(out), obj)
                n += 1
        self.assertGreaterEqual(n, len(RECORD_DEFS))

    def test_invalid_rejected_by_both(self):
        n = 0
        for def_name, path in fixture_files("invalid"):
            with self.subTest(path.name):
                data = load(path)
                with self.assertRaises(aa.ContractError, msg="schema validator accepted it"):
                    aa.validate(data, def_name)
                with self.assertRaises(aa.ContractError, msg="dataclass layer accepted it"):
                    aa.DEF_TYPES[def_name].from_dict(data)
                n += 1
        self.assertGreaterEqual(n, len(RECORD_DEFS))

    def test_known_divergences_are_exactly_the_documented_ones(self):
        """Rules the schema does not express: schema accepts, dataclass rejects. Pinned so a
        schema change that closes the gap (or a code change that opens a new one) is noticed."""
        names = []
        for def_name, path in fixture_files("dataclass_only_invalid"):
            with self.subTest(path.name):
                data = load(path)
                aa.validate(data, def_name)
                with self.assertRaises(aa.ContractError):
                    aa.DEF_TYPES[def_name].from_dict(data)
                names.append(def_name)
        self.assertEqual(set(names), {"Criterion"})


class StructuralAgreement(unittest.TestCase):
    """Independent of fixtures: field names, required sets and enum values match the schema."""

    NESTED = {
        ("EvidenceItem", "retrieval"): "Retrieval",
        ("AssuranceReport", "authorization"): "AuthorizationSection",
        ("AssuranceReport", "protocol"): "ProtocolSection",
        ("AssuranceReport", "outcome"): "OutcomeSection",
        ("AssuranceReport", "claim"): "ClaimSection",
    }

    def _pairs(self):
        defs = SCHEMA["$defs"]
        for name in RECORD_DEFS:
            yield name, defs[name], aa.DEF_TYPES[name]
        for (parent, prop), cls_name in self.NESTED.items():
            yield f"{parent}.{prop}", defs[parent]["properties"][prop], getattr(aa, cls_name)
        checks = defs["AssuranceReport"]["properties"]["protocol"]["properties"]["checks"]["items"]
        yield "AssuranceReport.protocol.checks[]", checks, aa.ProtocolCheck

    def test_field_names_and_required_sets(self):
        for label, sch, cls in self._pairs():
            with self.subTest(label):
                fields = dataclasses.fields(cls)
                self.assertEqual({f.name for f in fields}, set(sch["properties"]))
                required = {f.name for f in fields if f.default is dataclasses.MISSING}
                self.assertEqual(required, set(sch.get("required", [])))
                for f in fields:
                    if f.name not in required:
                        self.assertIs(f.default, aa.UNSET)

    def test_enum_values(self):
        for label, sch, cls in self._pairs():
            for prop, psch in sch["properties"].items():
                if "enum" not in psch:
                    continue
                with self.subTest(f"{label}.{prop}"):
                    enum_cls = models.enum_of(cls, prop)
                    self.assertEqual([e.value for e in enum_cls], psch["enum"])

    def test_verification_vocabulary_is_fixed(self):
        self.assertEqual([s.value for s in aa.CriterionStatus],
                         ["verified", "contradicted", "stale_inapplicable", "not_establishable"])


if __name__ == "__main__":
    unittest.main()
