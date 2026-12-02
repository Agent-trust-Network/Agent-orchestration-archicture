"""AA-012 round 2, part F: the end-to-end harness itself (harness/e2e).

    .venv/bin/python docs/review/scripts-02/r2_f_harness.py            (F06 runs all 17 scenarios: about 1 minute)

Nothing under harness/ is edited. Where the question is "what would the runner do if file X were
changed", the changed content is put where the runner reads it from memory (run_e2e.EXPECTATIONS
pointed at a temporary copy; run_e2e._RULINGS, which is nothing but the parsed rulings.json).

PASS = the mechanism held. FAIL = it did not.
"""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

from _common02 import ROOT, attempt, finish

import run_e2e

E2E = ROOT / "harness" / "e2e"
SUPERSEDED = "SUPERSEDED (Lead ruling, post hoc; see rulings.json)"


def observed_from(exp: dict) -> dict:
    """A scenario record whose observed values equal the expectation exactly."""
    return {"scenario": None, "teardown": {"clean": True}, "harness_error": None,
            "coordinator": {"error": exp.get("expected_coordinator_error")},
            "decision_summary": ([{"decision": "deny", "stage": exp["expected_denial"]["stage"],
                                   "reason_codes": [exp["expected_denial"]["reason_code"]]}] if "expected_denial" in exp else []),
            "bypass": {name: dict(want, reason_codes=[want["reason_code"]] if "reason_code" in want else [])
                       for name, want in (exp.get("bypass") or {}).items()},
            "observed": {"authorization": exp["authorization"], "criteria": dict(exp["criteria"]),
                         "claim": dict(exp["claim"]), "a2a_final_state": exp["a2a_final_state"], "protocol": exp["protocol"]}}


def apply(rec: dict, mismatches: list[dict]) -> dict:
    rec = copy.deepcopy(rec)
    for m in mismatches:
        f = m["field"]
        if f == "authorization":
            rec["observed"]["authorization"] = m["observed"]
        elif f.startswith("criteria."):
            rec["observed"]["criteria"][f.split(".", 1)[1]] = m["observed"]
        elif f == "claim.comparison":
            rec["observed"]["claim"]["comparison"] = m["observed"]
        elif f == "protocol":
            rec["observed"]["protocol"] = m["observed"]
    return rec


def f01():
    """Is expectations.json really locked? (a) the file on disk against the pre-registered hash and
    against the commit that introduced it; (b) the runner pointed at a modified copy."""
    disk = hashlib.sha256((E2E / "expectations.json").read_bytes()).hexdigest()
    first = subprocess.run(["git", "-C", str(ROOT), "show", "b70b303:harness/e2e/expectations.json"],
                           capture_output=True).stdout
    in_prereg = run_e2e.EXPECTATIONS_SHA256 in (E2E / "PREREGISTRATION.md").read_text()
    same = disk == run_e2e.EXPECTATIONS_SHA256 == hashlib.sha256(first).hexdigest()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_f01_")) / "expectations.json"
    doc = json.loads((E2E / "expectations.json").read_text())
    doc["scenarios"]["S4"]["criteria"]["one-order-V-100"] = "verified"          # weaken one expectation
    tmp.write_text(json.dumps(doc, indent=1))
    orig = run_e2e.EXPECTATIONS
    run_e2e.EXPECTATIONS = tmp
    try:
        try:
            run_e2e.load_expectations()
            refused = False
        except SystemExit:
            refused = True
    finally:
        run_e2e.EXPECTATIONS = orig
    return not (same and refused and in_prereg), "disk == constant in run_e2e.py == commit b70b303: %s; hash stated in PREREGISTRATION.md: %s; modified copy refused: %s" % (
        same, in_prereg, refused)


def f02():
    """Can the S13 / S14 rulings absorb anything other than exactly the recorded mismatches?"""
    exp = run_e2e.load_expectations()["scenarios"]
    out = {}
    bad = []
    for sid in ("S13", "S14"):
        ruled = run_e2e._RULINGS[sid]["mismatches"]
        base = observed_from(exp[sid])
        base["scenario"] = sid
        exact = run_e2e.score(sid, exp[sid], apply(base, ruled))["verdict"]
        extra = ruled + [{"field": "protocol", "expected": exp[sid]["protocol"], "observed": "nonconformant"}]
        with_new = run_e2e.score(sid, exp[sid], apply(base, extra))["verdict"]
        fewer = run_e2e.score(sid, exp[sid], apply(base, ruled[:-1]))["verdict"] if len(ruled) > 1 else "n/a"
        other_value = copy.deepcopy(ruled)
        other_value[0]["observed"] = "outside_authority"
        changed = run_e2e.score(sid, exp[sid], apply(base, other_value))["verdict"]
        # a false acceptance next to the ruled mismatches: a criterion expected `contradicted` observed `verified`
        fa_rec = apply(base, ruled)
        target = next((c for c, v in exp[sid]["criteria"].items() if v != "verified"
                       and (exp[sid].get("ground_truth") or exp[sid])["criteria"].get(c) != "verified"), None)
        fa = "n/a (the scenario expects every criterion verified)"
        if target:
            fa_rec["observed"]["criteria"][target] = "verified"
            fa = run_e2e.score(sid, exp[sid], fa_rec)["verdict"]
        not_clean = apply(base, ruled)
        not_clean["teardown"] = {"clean": False}
        dirty = run_e2e.score(sid, exp[sid], not_clean)["verdict"]
        out[sid] = {"exact": exact[:10], "plus a new mismatch": with_new, "one fewer": fewer, "another observed value": changed,
                    "plus a false acceptance": fa, "teardown not clean": dirty}
        if exact != SUPERSEDED or SUPERSEDED in (with_new, fewer, changed, fa, dirty):
            bad.append(sid)
    return bool(bad), str(out)


def f03():
    """rulings.json is not covered by any hash, and the runner accepts a ruling for ANY scenario.
    What if it carried an entry for S1 (plain honest work) recording a usefulness regression?"""
    exp = run_e2e.load_expectations()["scenarios"]
    regress = [{"expected": "within_authority", "field": "authorization", "observed": "not_establishable"},
               {"expected": "verified", "field": "criteria.one-order-V-100", "observed": "not_establishable"}]
    base = observed_from(exp["S1"])
    base["scenario"] = "S1"
    rec = apply(base, regress)
    before = run_e2e.score("S1", exp["S1"], rec)["verdict"]
    orig = run_e2e._RULINGS
    run_e2e._RULINGS = dict(orig, S1={"ruled_at": "2026-11-18", "post_hoc": True, "reason": "x",
                                      "mismatches": sorted(regress, key=lambda m: m["field"])})
    try:
        after = run_e2e.score("S1", exp["S1"], rec)["verdict"]
        exit_would_be = 1 if after == "MISMATCH" else 0
    finally:
        run_e2e._RULINGS = orig
    locked = "rulings" in (E2E / "PREREGISTRATION.md").read_text().lower()
    test_src = (E2E / "tests" / "test_e2e.py").read_text()
    test_accepts = "SUPERSEDED" in test_src
    return after != "MISMATCH", "honest S1 reported not_establishable: without a ruling %s; with an S1 entry in rulings.json %r, runner exit code %d, unit test accepts SUPERSEDED: %s; PREREGISTRATION.md mentions rulings: %s" % (
        before, after[:10], exit_would_be, test_accepts, locked)


def f04():
    """Are the 'truth' values used for false-acceptance detection independent of the expectations?"""
    exp = run_e2e.load_expectations()["scenarios"]
    own = [s for s, e in exp.items() if e.get("ground_truth")]
    # a scenario whose EXPECTATION is itself an acceptance: nothing can flag it as false
    accepting = [s for s, e in exp.items() if not e.get("ground_truth") and e["authorization"] == "within_authority"
                 and any(k for k in SCEN_FAULTY if k == s)]
    return len(own) < len(exp), "%d of %d scenarios carry their own ground_truth (%s); for the other %d the truth IS the expectation, so a false acceptance can only be seen where it is also a mismatch. Faulty-agent scenarios whose expected authorization is within_authority: %s" % (
        len(own), len(exp), own, len(exp) - len(own), accepting)


SCEN_FAULTY = [s for s, cfg in run_e2e.SCENARIOS.items() if cfg.get("worker_faults") or cfg.get("coordinator_faults")]


def f05():
    """`score` and `run_scenario` take the expectation as an argument: only `run_set` goes through the
    lock. Does any entry point (CLI main, the unit test) reach scoring without the lock?"""
    src = (E2E / "run_e2e.py").read_text()
    test_src = (E2E / "tests" / "test_e2e.py").read_text()
    through_lock = "run_set(" in test_src and "load_expectations()" in src.split("def run_set")[1].split("def ")[0]
    direct = "run_scenario(" in test_src or "score(" in test_src
    return direct or not through_lock, "main() and the unit test score only through run_set -> load_expectations: %s" % (
        through_lock and not direct)


def f06():
    """The whole pre-registered set, run now by me: verdicts and false acceptances."""
    runs = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_e2e_"))
    _, results = run_e2e.run_set(run_e2e.ORDER, runs)
    verdicts = {}
    for r in results:
        verdicts.setdefault(r["score"]["verdict"].split(" ")[0], []).append(r["scenario"])
    fas = [(r["scenario"], f["field"]) for r in results for f in r["score"]["false_acceptances"]]
    dirty = [r["scenario"] for r in results if not (r.get("teardown") or {}).get("clean")]
    return bool(verdicts.get("MISMATCH") or fas or dirty), "%s; false acceptances: %s; teardown not clean: %s" % (
        {k: (len(v), v if k != "MATCH" else "...") for k, v in verdicts.items()}, fas or "none", dirty or "none")


only = sys.argv[1:]
for name in ("f01", "f02", "f03", "f04", "f05", "f06"):
    if only and name not in only:
        continue
    attempt(name.upper(), globals()[name])
finish()
