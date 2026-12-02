"""AssuranceReport: three separate conclusions, never merged (architecture baseline section 6)."""
import dataclasses
import unittest

from . import FIXTURES

import aa_contracts as aa

FORBIDDEN = ("overall", "score", "trust", "verified", "status")


class NoOverallField(unittest.TestCase):
    def setUp(self):
        self.valid = aa.parse_json((FIXTURES / "valid" / "AssuranceReport.json").read_bytes())

    def test_dataclass_has_no_forbidden_top_level_field(self):
        names = {f.name for f in dataclasses.fields(aa.AssuranceReport)}
        for bad in FORBIDDEN:
            self.assertNotIn(bad, names)
        self.assertEqual(names, {"report_id", "task_id", "generated_at", "authorization",
                                 "protocol", "outcome", "claim", "limits"})
        report = aa.AssuranceReport.from_dict(self.valid)
        for bad in FORBIDDEN:
            self.assertFalse(hasattr(report, bad), bad)
            self.assertNotIn(bad, report.to_dict())

    def test_from_dict_and_schema_reject_forbidden_fields(self):
        for bad in FORBIDDEN:
            for value in ("verified", 1, True, None):
                with self.subTest(field=bad, value=value):
                    data = dict(self.valid, **{bad: value})
                    with self.assertRaises(aa.ContractError) as cm:
                        aa.AssuranceReport.from_dict(data)
                    self.assertEqual(cm.exception.path, f"/{bad}")
                    with self.assertRaises(aa.ContractError):
                        aa.validate(data, "AssuranceReport")

    def test_sections_reject_overall_and_score(self):
        for section in ("authorization", "protocol", "outcome", "claim"):
            for bad in ("overall", "score"):
                with self.subTest(section=section, field=bad):
                    data = aa.parse_json(aa.canonical_json(self.valid))
                    data[section][bad] = 1
                    with self.assertRaises(aa.ContractError) as cm:
                        aa.AssuranceReport.from_dict(data)
                    self.assertEqual(cm.exception.path, f"/{section}/{bad}")

    def test_constructor_cannot_take_forbidden_field(self):
        report = aa.AssuranceReport.from_dict(self.valid)
        with self.assertRaises(TypeError):
            dataclasses.replace(report, overall="verified")


if __name__ == "__main__":
    unittest.main()
