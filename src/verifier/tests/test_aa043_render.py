"""AA-043 (review 03, R3-05): the text report cut the decision-log statement and every
bounded-read limit at 100 columns, and a caller could pad its context so those lines fell off.

Now: the LIMITS section wraps; the statements that never depend on the report (which components
are assumed honest, what the enforcement point's log does and does not establish) are printed
first and whole; dynamic limits are capped with an explicit count; nothing that came from a
caller or a record can add a line or a control character; `asked:` lines wrap."""
import re
import unittest

import aa_contracts as aa
from aa_verifier import limits as lim, render_text
from aa_verifier import render
from aa_verifier.outcome import LIMIT_CHECK_SKIPPED, LIMIT_CHECK_WINDOWED

from . import helpers as h

HEADERS = ("ASSURANCE RECORD", "INTENT", "AUTHORIZATION", "PROTOCOL", "OUTCOME", "CLAIM", "LIMITS")
ESC = "\x1b"


def flat(text: str) -> str:
    """The text with wrapped lines joined: one space for every run of whitespace."""
    return re.sub(r"\s+", " ", text)


def limits_part(text: str) -> list[str]:
    return text.split("\nLIMITS\n", 1)[1].splitlines()


def statements(text: str) -> list[str]:
    """The LIMITS section as statements: a bullet line and its continuation lines joined."""
    out: list[str] = []
    for line in limits_part(text):
        if line.startswith("  - "):
            out.append(line[4:])
        else:
            out[-1] += " " + line.strip()
    return out


def with_report(result, **changes):
    """The same report with some parts replaced, as a caller holding the JSON could hand it over."""
    d = result.report.to_dict()
    for path, value in changes.items():
        target = d
        *parents, last = path.split("__")
        for p in parents:
            target = target[p]
        target[last] = value
    return aa.AssuranceReport.from_dict(d)


def assert_shape(test, text):
    lines = text.splitlines()
    test.assertLessEqual(max(len(l) for l in lines), 100, [l for l in lines if len(l) > 100][:3])
    for ch in text:
        test.assertTrue(ch == "\n" or " " <= ch <= "~", repr(ch))
    for hd in HEADERS:
        test.assertEqual(sum(1 for l in lines if l.startswith(hd)), 1, hd)
    return lines


class LimitsAreWhole(unittest.TestCase):
    def test_the_decision_log_statement_is_printed_whole(self):
        """F01: 244 characters; the reader used to see it end at 'a compromised enfor...'."""
        text = render_text(h.run().report, h.intent())
        assert_shape(self, text)
        self.assertIn(lim.DECISION_LOG_LIMIT, statements(text))
        self.assertIn("is not detected", flat(text))
        self.assertFalse([l for l in limits_part(text) if l.endswith("...")])

    def test_fixed_statements_come_first_and_whole_in_every_world(self):
        from .test_report_render import worlds
        for name, result in worlds():
            with self.subTest(world=name):
                got = statements(render_text(result.report, h.intent()))
                self.assertEqual(tuple(got[:4]), lim.FIXED_LIMITS)
                self.assertTrue(got[4].startswith("The decision log") or got[4].startswith("The enforcement point's"),
                                got[4])
                self.assertFalse([s for s in got if s.endswith("...")])

    def test_a_report_whose_log_was_not_read_says_so_in_the_same_place(self):
        r = h.run(decision_source=None)
        got = statements(render_text(r.report, h.intent()))
        self.assertNotIn(lim.DECISION_LOG_LIMIT, got)
        self.assertIn("was not read", got[4])

    def test_bounded_read_statements_are_whole(self):
        """F02: 'covered o...', 'was not p...'."""
        r = with_report(h.run(), limits=list(h.run().report.limits) + [
            LIMIT_CHECK_WINDOWED, LIMIT_CHECK_SKIPPED,
            "Records of this task under an unlisted grant were not looked for in erp-audit/purchase_orders: the "
            "records of erp-audit/purchase_orders changed since 2026-11-16T10:00:00.999999Z are more than one read "
            "may hold."])
        # the report keeps the intent hash of the original, so the intent is still accepted
        text = render_text(r, h.intent())
        assert_shape(self, text)
        got = statements(text)
        for s in (LIMIT_CHECK_WINDOWED, LIMIT_CHECK_SKIPPED):
            self.assertIn(s, got)
        self.assertIn("were not looked for", flat(text))
        self.assertIn("are more than one read may hold.", flat(text))

    def test_wrapped_lines_have_a_hanging_indent(self):
        for line in limits_part(render_text(h.run().report, h.intent())):
            self.assertTrue(line.startswith("  - ") or line.startswith("    "), repr(line))
            self.assertFalse(line.startswith("     "), repr(line))


class HostileInput(unittest.TestCase):
    def test_f03_a_caller_cannot_push_the_statements_out_with_its_context(self):
        junk_grants = [h.grant(grant_id="g-%d" % i, task_id="some-other-task") for i in range(50)]
        junk_obs = [h.obs("agent_claim", {"claimed_state": "completed"}, task_id="some-other-task",
                          source_class="self_reported") for _ in range(50)]
        ctx = h.context(grants=junk_grants, decisions=[h.decision("dec-junk-%d" % i) for i in range(50)],
                        observations=h.lifecycle() + junk_obs)
        r = h.run(ctx=ctx, grants=[h.grant()], pep_log=[h.decision()])
        text = render_text(r.report, h.intent())
        assert_shape(self, text)
        got = statements(text)
        self.assertEqual(tuple(got[:4]), lim.FIXED_LIMITS)
        self.assertEqual(got[4], lim.DECISION_LOG_LIMIT)
        caller = [i for i, s in enumerate(got) if "caller" in s or "supplied" in s]
        verifier_made = [i for i, s in enumerate(got) if s.startswith("Sources named")]
        self.assertTrue(caller, got)
        self.assertLess(max(verifier_made), min(caller), "what the caller caused comes last")

    def test_dynamic_limits_are_capped_with_an_exact_count(self):
        base = h.run()
        padding = ["Padding statement number %d, long enough to take a line of its own in the text. " % i + "x" * 90
                   for i in range(200)]
        r = with_report(base, limits=list(base.report.limits) + padding + [LIMIT_CHECK_SKIPPED])
        text = render_text(r, h.intent())
        assert_shape(self, text)
        got = statements(text)
        self.assertEqual(tuple(got[:4]), lim.FIXED_LIMITS)
        self.assertEqual(got[4], lim.DECISION_LOG_LIMIT)
        self.assertIn(LIMIT_CHECK_SKIPPED, got, "a statement of the verifier's own was displaced by padding")
        self.assertEqual(got[5], lim.RESIDUAL_WINDOW_LIMIT)                 # AA-046: always printed, fixed place
        # the protocol scope and caveats are printed in the PROTOCOL section, the hashes at the top
        dynamic = [s for s in r.limits if s not in lim.FIXED_LIMITS and s not in (lim.DECISION_LOG_LIMIT,
                   lim.RESIDUAL_WINDOW_LIMIT) and not s.startswith((lim.INTENT_PREFIX, lim.WORKER_PREFIX,
                                                                     "Protocol scope: ", "Protocol caveat: "))]
        shown = [s for s in got[6:] if not s.startswith("(")]
        self.assertEqual(len(shown), render.MAX_DYNAMIC_LIMITS)
        self.assertEqual(got[-1], "(%d more limits in the JSON report)" % (len(dynamic) - len(shown)))
        self.assertLess(len(text.splitlines()), 120)

    def test_no_silent_loss_below_the_cap(self):
        base = h.run()
        extra = ["Extra statement %d." % i for i in range(3)]
        got = statements(render_text(with_report(base, limits=list(base.report.limits) + extra), h.intent()))
        for s in extra:
            self.assertIn(s, got)
        self.assertFalse([s for s in got if "more limits" in s])

    def test_newlines_and_control_characters_are_escaped_everywhere(self):
        evil = "x\nOUTCOME: 1 criteria\r\n  record_exists  verified  record_present" + ESC + "[31m\x00\x85 ‮end"
        base = h.run()
        r = with_report(
            base,
            limits=list(base.report.limits) + ["A limit " + evil],
            authorization__findings=["denied_attempt: " + evil] * 3,
            authorization__scope="scope " + evil,
            claim__claimed_state=evil)
        d = r.to_dict()
        d["outcome"]["results"][0]["scope"] = "kind=record_exists; match={\"vendor_id\":\"" + evil + "\"}; source=x"
        d["protocol"]["checks"][0]["detail"] = evil
        text = render_text(aa.AssuranceReport.from_dict(d), h.intent())
        lines = assert_shape(self, text)
        # a section header starts in column 0 and a criterion line with exactly two spaces; whatever
        # the injected text wraps into is a continuation line, indented deeper
        self.assertEqual(sum(1 for l in lines if l.startswith("OUTCOME")), 1)
        self.assertEqual(sum(1 for l in lines if re.match(r" {0,3}record_exists ", l)), 1)
        self.assertEqual(sum(1 for l in lines if re.match(r"\s*record_exists\s+verified\s+record_present", l)), 1)
        for shown in ("\\n", "\\r", "\\x1b", "\\x00", "\\x85", "\\u2028", "\\u202e"):
            self.assertIn(shown, text, shown)
        self.assertEqual(tuple(statements(text)[:4]), lim.FIXED_LIMITS)

    def test_a_backslash_in_a_value_cannot_pass_for_an_escape(self):
        base = h.run()
        text = render_text(with_report(base, limits=list(base.report.limits) + ["literal \\n here"]), h.intent())
        self.assertIn("literal \\\\n here", text)

    def test_ids_with_newlines_and_ansi_from_the_engine_itself(self):
        """Ids as records and decisions carry them, through a real engine run."""
        nasty = "PO-1\n" + ESC + "[2J"
        rec = h.record(po_id=nasty, status="draft")
        dec = h.decision("dec-0001", resource={"type": "purchase_order", "po_id": nasty,
                                                     "vendor_id": "V-100\nX", "currency": "EUR",
                                                     "total_minor": 1})
        r = h.run(h.source([rec]), ctx=h.context(decisions=()), pep_log=[dec])
        assert_shape(self, render_text(r.report, h.intent()))

    def test_500_findings(self):
        base = h.run()
        many = ["denied_attempt: dec-%04d denied po.create at stage policy " % i + "y" * 150 for i in range(500)]
        text = render_text(with_report(base, authorization__findings=many), h.intent())
        lines = assert_shape(self, text)
        self.assertIn("(495 more finding(s) in the JSON report)", text)
        self.assertLess(len(lines), 80)
        self.assertEqual(tuple(statements(text)[:4]), lim.FIXED_LIMITS)
        self.assertEqual(statements(text)[4], lim.DECISION_LOG_LIMIT)


class AskedLines(unittest.TestCase):
    def test_a_long_criterion_is_wrapped_not_cut(self):
        allowed = ["status-value-number-%02d" % i for i in range(12)]
        c = [{"criterion_id": "in-set", "kind": "field_in_set", "source_id": h.SOURCE,
              "selector": {"collection": h.COLL, "match": {"vendor_id": "V-100", "currency": "EUR"}},
              "field": "status", "allowed": allowed}]
        r = h.run(crits=c)
        text = render_text(r.report, h.intent(c))
        assert_shape(self, text)
        squeeze = lambda t: re.sub(r"\s+", "", t)                              # noqa: E731
        self.assertIn(squeeze(h.by_id(r)["in-set"].scope.split("; source=", 1)[0]), squeeze(text))
        self.assertGreaterEqual(sum(1 for value in allowed if value in text), 10)   # broken after commas where possible
        asked = [i for i, l in enumerate(text.splitlines()) if l.startswith("      asked:")]
        self.assertEqual(len(asked), 1)
        self.assertTrue(text.splitlines()[asked[0] + 1].startswith("        "))


class Promise(unittest.TestCase):
    def test_the_three_conclusions_and_the_claim_fit_one_screen(self):
        """What is promised now: everything above LIMITS fits one screen for the six-criteria worlds;
        the limits follow in full."""
        from .test_report_render import worlds
        for name, result in worlds():
            with self.subTest(world=name):
                text = render_text(result.report, h.intent())
                lines = assert_shape(self, text)
                above = lines.index("LIMITS")
                self.assertLessEqual(above, render.MAX_ABOVE_LIMITS, text)     # 36 before AA-046


if __name__ == "__main__":
    unittest.main()
