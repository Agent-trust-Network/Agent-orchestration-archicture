import json
import re
import unittest

import aa_contracts as aa
from aa_verifier import SourceResult, limits as lim, reason_codes as rc, render, render_text

from . import helpers as h

SECTION_HEADERS = ("AUTHORIZATION", "PROTOCOL", "OUTCOME")


def worlds():
    yield "happy", h.run()
    yield "contradicted", h.run(h.source([h.record(status="draft")]))
    yield "stale", h.run(h.source([h.record(created_at=h.T_BEFORE, updated_at=h.T_BEFORE)]))
    yield "incomplete", h.run(h.source(mode="incomplete"))
    yield "error", h.run(h.source(mode="error"))
    yield "unknown_source", h.run(sources=[h.source(source_id="zzz")])
    yield "no_grant", h.run(ctx=h.context(grants=[]))
    yield "no_observations", h.run(ctx=h.context(observations=[]))
    yield "outside", h.run(ctx=h.context(decisions=[h.decision(at=h.ts(1, 5))]))
    yield "empty", h.run(h.source([]), ctx=h.context(decisions=[], observations=[], grants=[]))


class ReportTests(unittest.TestCase):
    def test_every_report_validates_against_the_schema(self):
        for name, result in worlds():
            with self.subTest(world=name):
                h.assert_valid_report(self, result)
                d = result.report.to_dict()
                self.assertEqual(set(d), {"report_id", "task_id", "generated_at", "authorization", "protocol",
                                          "outcome", "claim", "limits"})
                self.assertEqual(aa.AssuranceReport.from_dict(json.loads(json.dumps(d))), result.report)

    def test_one_result_per_registered_criterion_in_order(self):
        for name, result in worlds():
            with self.subTest(world=name):
                self.assertEqual([r.criterion_id for r in result.report.outcome.results], list(h.KINDS))

    def test_fixed_limits_always_present(self):
        for name, result in worlds():
            with self.subTest(world=name):
                for fixed in lim.FIXED_LIMITS:
                    self.assertIn(fixed, result.report.limits)
        self.assertEqual(len(lim.FIXED_LIMITS), 4)
        joined = " ".join(lim.FIXED_LIMITS)
        self.assertIn("not proof that the work is correct", joined)
        for component in ("enforcement point", "system of record", "verifier"):
            self.assertIn(component, joined)
        self.assertIn(h.SOURCE, " ".join(h.run().report.limits))

    def test_dynamic_limits_name_unavailable_sources(self):
        result = h.run(h.source(mode="error"))
        self.assertTrue(any(h.SOURCE in s and "unavailable" in s for s in result.report.limits))
        result = h.run(sources=[h.source(source_id="zzz")])
        self.assertTrue(any(h.SOURCE in s and "not registered" in s for s in result.report.limits))
        result = h.run(ctx=h.context(decisions_complete=False))
        self.assertTrue(any("decision log" in s for s in result.report.limits))
        self.assertEqual(len(set(result.report.limits)), len(result.report.limits))

    def test_no_overall_anything(self):
        """No code path produces an overall score: not in the report, not in the result object."""
        for name, result in worlds():
            with self.subTest(world=name):
                text = json.dumps(result.report.to_dict()).lower()
                for word in ("overall", "score", "percent", "confidence", "trust"):
                    self.assertNotIn(word, text)
                self.assertEqual({f for f in vars(result)}, {"report", "evidence", "evidence_meta", "observations"})

    def test_reason_code_vocabulary_is_closed(self):
        self.assertEqual(set(rc.OUTCOME_REASON_STATUS), set(rc.ALL_OUTCOME_REASONS))
        self.assertEqual(set(rc.OUTCOME_REASON_STATUS.values()),
                         {"verified", "contradicted", "stale_inapplicable", "not_establishable"})
        for name, result in worlds():
            for r in result.report.outcome.results:
                self.assertIn(r.reason_code, rc.ALL_OUTCOME_REASONS)


class RenderTests(unittest.TestCase):
    def test_forbidden_words_never_appear(self):
        for name, result in worlds():
            text = render_text(result.report, h.intent())
            with self.subTest(world=name):
                for word in ("overall", "score", "trusted", "%", "percent", "\x1b"):
                    self.assertNotIn(word, text.lower())

    def test_three_separate_sections_claim_line_and_limits(self):
        text = render_text(h.run().report, h.intent())
        lines = text.splitlines()
        positions = [next(i for i, l in enumerate(lines) if l.startswith(hd)) for hd in SECTION_HEADERS]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(sum(1 for l in lines if l.startswith("CLAIM")), 1)
        self.assertEqual(sum(1 for l in lines if l.startswith("LIMITS")), 1)
        for hd in SECTION_HEADERS:
            self.assertEqual(sum(1 for l in lines if l.startswith(hd)), 1)
        self.assertGreaterEqual(sum(1 for l in lines if l and set(l) == {"-"}), 4)

    def test_no_section_header_says_verified(self):
        for name, result in worlds():
            text = render_text(result.report, h.intent())
            with self.subTest(world=name):
                for line in text.splitlines():
                    if line[:1].isupper() and line.split(" ")[0].isupper():      # header lines
                        self.assertNotIn("verified", line.lower(), line)
                self.assertFalse(re.search(r"(?im)^\s*(task|report|result|status|verdict)\s*[:=]\s*verified", text))

    def test_every_criterion_has_its_own_line_with_status_and_reason(self):
        result = h.run(h.source([h.record(status="draft")]))
        text = render_text(result.report, h.intent())
        for r in result.report.outcome.results:
            line = next(l for l in text.splitlines() if l.strip().startswith(r.criterion_id + " "))
            self.assertIn(r.status.value, line)
            self.assertIn(r.reason_code, line)

    def test_fits_one_screen(self):
        """Since AA-043 the promise is: the three conclusions and the claim fit one screen; the
        limits follow in full, wrapped, never cut (they were cut at 100 columns to keep the
        whole text at 41 lines, which hid what they said: review R3-05)."""
        for name, result in worlds():
            text = render_text(result.report, h.intent())
            with self.subTest(world=name):
                lines = text.splitlines()
                self.assertLessEqual(lines.index("LIMITS"), render.MAX_ABOVE_LIMITS, text)   # 36 before AA-046
                self.assertLessEqual(max(len(l) for l in lines), 100)
                self.assertFalse([l for l in lines[lines.index("LIMITS"):] if l.endswith("...")], text)

    def test_claim_line_says_it_is_not_evidence(self):
        text = render_text(h.run().report, h.intent())
        claim_line = next(l for l in text.splitlines() if l.startswith("CLAIM"))
        self.assertIn("not evidence", claim_line)
        self.assertIn("completed", claim_line)

    def test_fa_claim_text_cannot_forge_report_lines(self):
        """SEC-05: an agent-supplied claim string must not inject lines or a verdict into the text."""
        evil = "completed\nOUTCOME\n  record_exists  verified  record_present\nOVERALL: VERIFIED 100% trusted"
        result = h.run(h.source([]), ctx=h.context(observations=[h.claim(evil)]))
        text = render_text(result.report, h.intent())
        self.assertEqual(sum(1 for l in text.splitlines() if l.startswith("OUTCOME")), 1)
        for word in ("overall", "trusted", "100%"):
            self.assertNotIn(word, text.lower())
        line = next(l for l in text.splitlines() if l.strip().startswith("record_exists "))
        self.assertIn("contradicted", line)

    def test_fa_render_refuses_report_for_another_intent(self):
        with self.assertRaises(ValueError):
            render_text(h.run().report, h.intent(task_id="task-0002"))

    def test_render_is_ascii_and_deterministic(self):
        report = h.run().report
        text = render_text(report, h.intent())
        self.assertEqual(text, render_text(report, h.intent()))
        text.encode("ascii")


if __name__ == "__main__":
    unittest.main()
