"""Round 5, part 6: the text report for an honest run (S1) and for S2, with the harness wiring;
then the same reports with a realistic worker URL and principal id put in place of the test ones
(the report's own strings are replaced, then rendered again with render_text).

FAIL = above-LIMITS part over render.MAX_ABOVE_LIMITS (50), a scope sentence cut, a line over 100
columns, or an overall-verdict word.

    .venv/bin/python docs/review/scripts-05/r5_g_render.py
"""
from __future__ import annotations

import json
import pathlib
import re
import tempfile

from _c5 import aa, attempt, finish, render_text

import run_e2e  # noqa: E402
from aa_verifier import render as R  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parent / "output"
URL = "https://procurement-worker-07.eu-west-1.agents.internal.example-corp.com:8443"
PRINCIPAL = "spiffe://example-corp.com/ns/procurement/sa/purchase-order-worker"


def run(sid):
    d = tempfile.TemporaryDirectory(prefix="aa-r5g-")
    exp = run_e2e.load_expectations()
    out = pathlib.Path(d.name) / sid
    rec = run_e2e.run_scenario(sid, exp["scenarios"][sid], exp["fixed_setup"], out)
    report = json.loads((out / "report.json").read_text())
    intent = aa.TaskIntent.from_dict(json.loads((out / "intent.json").read_text()))
    worker = json.loads((out / "expected_worker.json").read_text())
    d.cleanup()
    return rec, report, intent, worker


def measure(text: str) -> dict:
    lines = text.splitlines()
    above = next((i for i, ln in enumerate(lines) if ln.startswith("LIMITS")), len(lines))
    scope_lines = [ln for ln in lines if "Protocol scope" in ln]
    return {"lines": len(lines), "above_limits": above, "widest": max(len(ln) for ln in lines),
            "ascii": text.isascii(), "overall_words": sorted({w for w in ("overall", "verdict", "score", "passed",
                                                                         "pass rate", "%") if w in text.lower()})}


def realistic(report: dict, worker: dict) -> dict:
    s = json.dumps(report)
    s = s.replace(worker["a2a_url"], URL).replace("worker-ts", PRINCIPAL)
    return json.loads(s)


def main():
    for sid in ("S1", "S2"):
        def case(sid=sid):
            rec, report, intent, worker = run(sid)
            text = render_text(aa.AssuranceReport.from_dict(report), intent)
            (OUT / ("text_%s.txt" % sid)).write_text(text + "\n")
            m = measure(text)
            r2 = realistic(report, worker)
            text2 = render_text(aa.AssuranceReport.from_dict(r2), intent)
            (OUT / ("text_%s_realistic_url.txt" % sid)).write_text(text2 + "\n")
            m2 = measure(text2)
            scope = next(x for x in report["limits"] if x.startswith("Protocol scope: "))
            scope_words = len(scope.split())
            printed = re.sub(r"\s+", " ", text)
            whole = re.sub(r"\s+", " ", scope[len("Protocol scope: "):]) in printed
            bad = m["above_limits"] > R.MAX_ABOVE_LIMITS or m2["above_limits"] > R.MAX_ABOVE_LIMITS or m["widest"] > 100 \
                or m2["widest"] > 100 or m["overall_words"] or not whole
            shown = [ln.strip() for ln in text.splitlines() if ln.startswith("  not_checked") or ln.startswith("  (")]
            blocking = "worker_activity_corroborated" in " ".join(shown)
            return bad, ("%s: checks listed on screen %s; the corroboration check listed: %s | test URL %s | realistic URL (%d chars) and principal (%d chars) %s | scope sentence %d "
                         "words, printed whole: %s | MAX_ABOVE_LIMITS %d" % (
                             sid, shown, blocking, m, len(URL), len(PRINCIPAL), m2, scope_words, whole, R.MAX_ABOVE_LIMITS))
        attempt("T-%s" % sid, case)
    finish()


if __name__ == "__main__":
    main()
