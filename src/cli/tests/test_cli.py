"""Tests of the developer command (AA-011). Real components throughout: every `demo` here starts
the real stack through the end-to-end runner.

    .venv/bin/python -m unittest discover -s cli/tests -t .
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "e2e"))

from cli import envcheck, scenarios  # noqa: E402
from cli.main import build_parser, main  # noqa: E402

import run_e2e  # noqa: E402
import topology  # noqa: E402

PY = str(ROOT / ".venv" / "bin" / "python")
if not os.path.exists(PY):
    PY = sys.executable
FORBIDDEN = ("overall", "score", "trusted", "%")
EXPECTED_IDS = {"honest": "S1", "claims-done-did-nothing": "S2", "partial": "S3", "duplicate": "S4",
                "over-limit": "S6", "wrong-vendor": "S7", "widen-grant": "S8", "revoked": "S10",
                "evidence-down": "S11", "bypass": "S15", "crash": "S16"}
RULE = "-" * 72

_tmp: str | None = None
_demo: dict[str, tuple[int, str, str, pathlib.Path]] = {}


def setUpModule():
    global _tmp
    _tmp = tempfile.mkdtemp(prefix="aa-cli-tests-")


def tearDownModule():
    shutil.rmtree(_tmp, ignore_errors=True)


def call(*argv: str) -> tuple[int, str, str]:
    """Run the command in this process, so that a child it leaves behind is our child."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:          # argparse
            code = e.code if isinstance(e.code, int) else 2
    return code, out.getvalue(), err.getvalue()


def listening(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def run_dir_of(output: str) -> pathlib.Path:
    m = re.search(r"every record as JSON: (\S+)", output)
    assert m, "the walkthrough does not say where the run record is"
    return pathlib.Path(m.group(1))


def demo(name: str) -> tuple[int, str, str, pathlib.Path]:
    """One real run per scenario name, shared by the tests of this module."""
    if name not in _demo:
        code, out, err = call("demo", "--scenario", name, "--runs-dir", os.path.join(_tmp, name))
        _demo[name] = (code, out, err, run_dir_of(out) if code == 0 else pathlib.Path())
    return _demo[name]


def report_block(output: str) -> list[str]:
    """The lines printed by the verifier's render_text inside a walkthrough."""
    lines = output.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("ASSURANCE RECORD"))
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("LIMITS"))
    while end + 1 < len(lines) and lines[end + 1].startswith(("  - ", "    ")):
        end += 1
    return lines[start:end + 1]


def outcome_lines(output: str) -> list[str]:
    block = report_block(output)
    start = next(i for i, ln in enumerate(block) if ln.startswith("OUTCOME:"))
    end = next(i for i in range(start, len(block)) if block[i] == RULE)
    return block[start:end]


class NothingLeftBehind(unittest.TestCase):
    """After every test: no child process of this process, and no port of the last run open."""

    def tearDown(self):
        self.assertEqual(topology._children(), [], "a child process was left behind")
        for code, out, _, scn in _demo.values():
            if code == 0:
                td = json.loads((scn / "scenario_result.json").read_text())["teardown"]
                self.assertTrue(td["clean"], td)
                still = {n: p for n, p in td["ports_checked"].items() if listening(p)}
                self.assertEqual(still, {}, "a port of the run is still listening")


class Names(NothingLeftBehind):
    def test_each_friendly_name_maps_to_an_existing_scenario(self):
        self.assertEqual({n: scenarios.scenario_id(n) for n in scenarios.FRIENDLY}, EXPECTED_IDS)
        for name, sid in EXPECTED_IDS.items():
            self.assertIn(sid, run_e2e.SCENARIOS, name)

    def test_default_and_tour(self):
        self.assertEqual(scenarios.DEFAULT, "honest")
        self.assertEqual(scenarios.TOUR, ("honest", "claims-done-did-nothing", "over-limit", "evidence-down"))

    def test_list_shows_every_name_on_one_line_each(self):
        code, out, _ = call("demo", "--list")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual([ln.split()[0] for ln in lines], list(EXPECTED_IDS))
        self.assertEqual([ln.split()[1] for ln in lines], list(EXPECTED_IDS.values()))
        self.assertLessEqual(max(map(len, lines)), 79)

    def test_unknown_scenario_is_refused_not_run(self):
        code, out, err = call("demo", "--scenario", "S13")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")


class DemoHonest(NothingLeftBehind):
    def test_three_section_headers_and_verified_only_in_outcome_lines(self):
        code, out, err, _ = demo("honest")
        self.assertEqual(code, 0, err)
        for header in ("AUTHORIZATION: within_authority", "PROTOCOL: conformant", "OUTCOME: 7 criteria"):
            self.assertEqual(sum(1 for ln in out.splitlines() if ln.startswith(header)), 1, header)
        with_word = [ln for ln in out.splitlines() if "verified" in ln.lower()]
        self.assertEqual(len(with_word), 7)
        inside = outcome_lines(out)
        for ln in with_word:
            self.assertIn(ln, inside)

    def test_report_is_the_verifiers_own_rendering_unchanged(self):
        _, out, _, scn = demo("honest")
        stored = (scn / "report.txt").read_text().rstrip("\n").splitlines()      # written by the runner with render_text
        self.assertEqual(report_block(out), stored)

    def test_every_section_names_its_source_and_kind(self):
        _, out, _, _ = demo("honest")
        lines = out.splitlines()
        heads = [i for i, ln in enumerate(lines) if re.match(r"^(\d\. [A-Z]|   [a-e]\. |AFTER THE RUN)", ln)]
        self.assertGreaterEqual(len(heads), 8)
        for i in heads:
            if lines[i].startswith("2. "):          # its parts a. to d. each carry their own
                continue
            self.assertTrue(lines[i + 1].startswith("   source: "), lines[i])
            following = "\n".join(lines[i + 1:i + 5])
            self.assertIn("   kind:   ", following, lines[i])
        text = out
        self.assertIn("kind:   claim (self-reported)", text)
        self.assertIn("kind:   enforcement record", text)
        self.assertIn("system-of-record evidence", text)

    def test_what_happened_is_shown(self):
        _, out, _, _ = demo("honest")
        self.assertIn("submitted -> working -> completed", out)
        self.assertIn("ALLOW po.create  via MCP tool po_create; stage policy; reason", out)
        self.assertIn("ALLOW po.submit  via MCP tool po_submit; stage policy; reason", out)
        self.assertIn("policy.permit", out)
        self.assertIn("count_equals  exactly 1 record where vendor_id=V-100", out)

    def test_width_outside_the_verifiers_report(self):
        for name in ("honest", "bypass", "revoked"):
            _, out, _, _ = demo(name)
            block = report_block(out)
            long = [ln for ln in out.splitlines() if len(ln) > 79 and ln not in block
                    and "every record as JSON" not in ln and "-m cli report" not in ln]
            self.assertEqual(long, [], name)

    def test_no_colour_by_default_and_colour_on_request(self):
        _, out, _, scn = demo("honest")
        self.assertNotIn("\x1b", out)
        code, coloured, _ = call("report", str(scn), "--color")
        self.assertEqual(code, 0)
        self.assertIn("\x1b[1m", coloured)

    def test_positional_name_and_default(self):
        a = build_parser().parse_args(["demo", "partial"])
        self.assertEqual((a.name, a.scenario), ("partial", None))
        a = build_parser().parse_args(["demo"])
        self.assertEqual((a.name, a.scenario), (None, None))        # cmd_demo falls back to scenarios.DEFAULT


class DemoClaimsDoneDidNothing(NothingLeftBehind):
    def test_claim_is_completed_and_a_criterion_is_contradicted(self):
        code, out, err, _ = demo("claims-done-did-nothing")
        self.assertEqual(code, 0, err)
        self.assertIn("     claimed_state: completed", out)
        self.assertIn("CLAIM (agent's statement, not evidence): completed", out)
        contradicted = [ln for ln in outcome_lines(out) if " contradicted " in ln]
        self.assertGreaterEqual(len(contradicted), 1)
        self.assertIn("no call reached the enforcement point", out)
        self.assertNotIn("AUTHORIZATION: within_authority", out)

    def test_exit_code_is_zero_whatever_the_report_says(self):
        for name in ("claims-done-did-nothing", "evidence-down", "crash", "widen-grant"):
            self.assertEqual(demo(name)[0], 0, name)
        self.assertEqual(len([ln for ln in outcome_lines(demo("evidence-down")[1]) if "not_establishable" in ln]), 7)


class DenialsCarryTheirReasonCode(NothingLeftBehind):
    def test_each_deny_is_shown_with_stage_and_reason(self):
        for name, stage, reason in (("over-limit", "policy", "policy.amount_over_limit"),
                                    ("wrong-vendor", "policy", "policy.vendor_not_allowed"),
                                    ("revoked", "grant_check", "grant.revoked")):
            _, out, _, _ = demo(name)
            flat = re.sub(r"\s+", " ", out)
            self.assertRegex(flat, rf"DENY po\.create via MCP tool po_create; stage {stage}; reason [a-z_., ]*{re.escape(reason)}", name)

    def test_bypass_shows_both_direct_calls_refused(self):
        _, out, _, _ = demo("bypass")
        flat = re.sub(r"\s+", " ", out)
        self.assertIn("no token: HTTP 401 missing_token; record created: no", flat)
        self.assertIn("DENY po.create via direct ERP write API; stage policy", flat)

    def test_widen_grant_shows_the_refusal_and_no_claim(self):
        _, out, _, _ = demo("widen-grant")
        self.assertIn("coordinator reported: grant_refused", out)
        self.assertIn("no claim was received", out)


class ForbiddenWords(NothingLeftBehind):
    def _check(self, label: str, text: str):
        low = text.lower()
        for word in FORBIDDEN:
            self.assertNotIn(word, low, f"{label}: forbidden {word!r}")
        self.assertIsNone(re.search(r"\bverdict:", low), label)

    def test_all_demo_output(self):
        for name in scenarios.FRIENDLY:
            code, out, err, _ = demo(name)
            self.assertEqual(code, 0, f"{name}: {err}")
            self._check(name, out + err)

    def test_tour_list_check_report_and_help(self):
        code, out, err = call("tour", "--runs-dir", os.path.join(_tmp, "tour"))
        self.assertEqual(code, 0, err)
        self._check("tour", out + err)
        for name in scenarios.TOUR:
            self.assertIn(f"Agent Assurance demo: {name} ", out)
        self.assertIn("What this does not show", out)
        for needle in ("scripted", "simulators", "One trust domain", "Not security-certified", "more review is pending"):
            self.assertIn(needle, out)
        self.assertEqual(out.count("### Tour "), 4)
        for args in (("demo", "--list"), ("check",), ("report", str(demo("honest")[3].parent))):
            code, out, err = call(*args)
            self.assertEqual(code, 0, err)
            self._check(" ".join(args[:1]), out + err)
        parser = build_parser()
        helps = [parser.format_help()] + [sp.format_help() for sp in parser._subparsers._group_actions[0].choices.values()]
        for text in helps:
            self._check("help", text)
            self.assertIn("never encode a verdict", re.sub(r"\s+", " ", text))


class Report(NothingLeftBehind):
    def test_rerenders_a_stored_run_without_starting_anything(self):
        _, shown, _, scn = demo("claims-done-did-nothing")
        before = sorted(p.name for p in scn.iterdir())
        for args in ((str(scn.parent), "S2"), (str(scn.parent), "claims-done-did-nothing"), (str(scn),), (str(scn.parent),)):
            code, out, err = call("report", *args)
            self.assertEqual(code, 0, err)
            self.assertEqual(report_block(out), report_block(shown))
            self.assertIn("nothing was started", out)
            self.assertIn("EVIDENCE INDEX", out)
            self.assertRegex(out, r"ev-[0-9a-f]{8} +authz-audit +grants of the task")
        self.assertEqual(sorted(p.name for p in scn.iterdir()), before)

    def test_evidence_index_marks_an_incomplete_read(self):
        _, _, _, scn = demo("evidence-down")
        code, out, _ = call("report", str(scn))
        self.assertEqual(code, 0)
        self.assertRegex(out, r"erp-audit +purchase_orders stamped grant-[0-9a-f]{8} +0  NO")
        self.assertIn("error: page 1: HTTP 503", out)

    def test_a_run_of_the_runner_itself_can_be_shown(self):
        """A directory written by harness/e2e/run_e2e.py, not by this command."""
        d = pathlib.Path(_tmp) / "runner"
        with contextlib.redirect_stdout(io.StringIO()):
            run_dir, _ = run_e2e.run_set(["S3"], d)
        code, out, err = call("report", str(run_dir))
        self.assertEqual(code, 0, err)
        self.assertIn("Stored run: partial (S3)", out)

    def test_refusals(self):
        _, _, _, scn = demo("honest")
        for args in ((os.path.join(_tmp, "nowhere"),), (str(scn.parent), "S9"), (_tmp,)):
            code, out, err = call("report", *args)
            self.assertEqual(code, 2, args)
            self.assertEqual(out, "")
            self.assertTrue(err.strip())
        broken = pathlib.Path(_tmp) / "broken" / "S1"
        shutil.copytree(scn, broken)
        report = json.loads((broken / "report.json").read_text())
        report["outcome"]["results"].pop()                      # no longer one result per criterion
        (broken / "report.json").write_text(json.dumps(report))
        code, out, err = call("report", str(broken))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("cannot be rendered", err)


class Check(NothingLeftBehind):
    def test_passes_in_this_environment(self):
        code, out, err = call("check")
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("PROBLEM", out)
        self.assertIn("Python packages installed at the versions pinned in uv.lock", out)
        self.assertIn("node_modules present", out)

    def test_reports_each_problem_and_exits_1(self):
        saved = envcheck.WORKER_DIR, envcheck.MIN_NODE, envcheck.MIN_PYTHON
        try:
            envcheck.WORKER_DIR = pathlib.Path(_tmp) / "no-worker-here"
            envcheck.MIN_NODE, envcheck.MIN_PYTHON = 99, (9, 0)
            code, out, _ = call("check")
        finally:
            envcheck.WORKER_DIR, envcheck.MIN_NODE, envcheck.MIN_PYTHON = saved
        self.assertEqual(code, 1)
        self.assertEqual(out.count("PROBLEM"), 3)
        self.assertIn("npm ci --ignore-scripts", out)
        self.assertIn("is too old", out)
        self.assertIn("3 problem(s)", out)

    def test_a_wrong_package_version_is_a_problem(self):
        real = envcheck.importlib.metadata.version
        try:
            envcheck.importlib.metadata.version = lambda n: "0.0.1" if n == "cedarpy" else real(n)
            ok, bad = envcheck.check_python_packages()
        finally:
            envcheck.importlib.metadata.version = real
        self.assertEqual(len(bad), 1)
        self.assertIn("cedarpy is 0.0.1, uv.lock pins 4.12.2", bad[0])


class AsACommand(NothingLeftBehind):
    """`python -m cli` as a developer runs it, in its own process."""

    def _run(self, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run([PY, "-m", "cli", *argv], cwd=ROOT, capture_output=True, text=True, timeout=120)

    def test_demo_runs_exits_0_and_leaves_nothing(self):
        p = self._run("demo", "honest", "--runs-dir", os.path.join(_tmp, "subprocess"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stderr, "")
        self.assertIn("Agent Assurance demo: honest (S1)", p.stdout)
        td = json.loads((run_dir_of(p.stdout) / "scenario_result.json").read_text())["teardown"]
        self.assertTrue(td["clean"], td)
        self.assertEqual(td["child_processes"], [])
        self.assertEqual({n: port for n, port in td["ports_checked"].items() if listening(port)}, {})

    def test_help_states_what_exit_codes_mean(self):
        p = self._run("--help")
        self.assertEqual(p.returncode, 0)
        self.assertIn("Exit codes never encode a verdict", re.sub(r"\s+", " ", p.stdout))

    def test_example_script_runs_and_exits_0(self):
        p = subprocess.run([PY, str(ROOT / "docs" / "demo" / "example_register_and_verify.py")], cwd=ROOT,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        for header in ("AUTHORIZATION: ", "PROTOCOL: ", "OUTCOME: 4 criteria"):
            self.assertIn(header, p.stdout)
        self.assertIn("stack stopped: clean", p.stdout)


if __name__ == "__main__":
    unittest.main()
