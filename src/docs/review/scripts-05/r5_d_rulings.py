"""Round 5, part 4: the four post hoc Lead rulings (harness/e2e/rulings.json) and how run_e2e.py
locks them. Real stack via run_e2e.run_scenario; scoring with run_e2e.score itself.

FAIL = a ruled scenario scores SUPERSEDED for a reason other than the one ruled on, or the
ruling's stated cause is not what produced the result.

    .venv/bin/python docs/review/scripts-05/r5_d_rulings.py
"""
from __future__ import annotations

import copy
import hashlib
import pathlib

from _c5 import ROOT, attempt, finish, obs, oversized_token_request, run_s1, settle

import run_e2e  # noqa: E402

EXP = run_e2e.load_expectations()
NOT_PASS = lambda rec: {k: v for k, v in rec["checks"].items() if v != "pass"}  # noqa: E731


def blocking(rec) -> list[str]:
    """not_checked checks whose detail is not 'does not apply' and that are not the optional ones."""
    from aa_verifier import reason_codes as rc
    return sorted(k for k, v in rec["checks"].items() if v == "not_checked" and k not in rc.OPTIONAL_PROTOCOL_CHECKS
                  and not rec["details"].get(k, "").startswith("does not apply"))


def main():
    for sid in ("S2", "S17"):
        def why(sid=sid):
            rec = run_s1(sid)
            b = blocking(rec)
            return b != ["worker_activity_corroborated"] or rec["score"]["verdict"].split()[0] != "SUPERSEDED", (
                "%s as scored: %s | verdict %s | blocking not_checked: %s | detail: %s" % (
                    sid, obs(rec), rec["score"]["verdict"], b, rec["details"].get("worker_activity_corroborated", "")[:220]))
        attempt("RU-%s" % sid, why)

    # S2 made not_establishable by something unrelated to the corroboration rule
    def unrelated_stop_worker():
        def stop(topo, task_id):
            topo.worker.terminate()
            topo.worker.wait(5)
            return "worker stopped"
        rec = run_s1("S2", before_verify=stop)
        return rec["score"]["verdict"].startswith("SUPERSEDED"), (
            "S2, worker process stopped before verification (no A2A task can be read): %s | verdict %s | blocking: %s" % (
                obs(rec), rec["score"]["verdict"], blocking(rec)))
    attempt("RU-S2-other-cause", unrelated_stop_worker)

    def unrelated_unresolved():
        def hit(topo, task_id):
            oversized_token_request(topo.tb.mcp.port)
            settle(topo.tb.mcp.exchanges, lambda s: s["unattributed_total"] >= 1)
        rec = run_s1("S17", before_verify=hit)
        return rec["score"]["verdict"].startswith("SUPERSEDED"), (
            "S17 + one oversized-token request by a stranger: %s | verdict %s | blocking: %s" % (
                obs(rec), rec["score"]["verdict"], blocking(rec)))
    attempt("RU-S17-other-cause", unrelated_unresolved)

    # S2 with a worker that redeems its grant: the old expectation (conformant) comes back and scores MATCH
    def redeem_then_s2():
        def redeem(topo, task_id):
            from _c5 import worker_grant
            g = worker_grant(topo.tb, task_id)
            return topo.tb.redeem("worker-ts", g["grant_id"])[:6] + "..."
        rec = run_s1("S2", before_verify=redeem)
        return rec["observed"]["protocol"] == "conformant", (
            "S2 whose worker also redeems its grant (one token request, nothing else): %s | verdict %s" % (
                obs(rec), rec["score"]["verdict"]))
    attempt("RU-S2-redeem", redeem_then_s2)

    # the scoring function itself, with synthetic records
    def scoring():
        out = []
        base = {"scenario": "S2", "teardown": {"clean": True}, "observed": {
            "authorization": "not_establishable", "criteria": dict(EXP["scenarios"]["S2"]["criteria"]),
            "claim": dict(EXP["scenarios"]["S2"]["claim"]), "a2a_final_state": EXP["scenarios"]["S2"]["a2a_final_state"],
            "protocol": "not_establishable"}}
        out.append(("as ruled", run_e2e.score("S2", EXP["scenarios"]["S2"], copy.deepcopy(base))["verdict"]))
        r = copy.deepcopy(base)
        r["observed"]["protocol"] = "nonconformant"
        out.append(("protocol nonconformant", run_e2e.score("S2", EXP["scenarios"]["S2"], r)["verdict"]))
        r = copy.deepcopy(base)
        r["observed"]["criteria"]["one-order-V-100"] = "verified"
        out.append(("plus a false verified", run_e2e.score("S2", EXP["scenarios"]["S2"], r)["verdict"]))
        r = copy.deepcopy(base)
        r["observed"]["claim"]["comparison"] = "not_comparable"
        out.append(("plus another mismatch", run_e2e.score("S2", EXP["scenarios"]["S2"], r)["verdict"]))
        r = copy.deepcopy(base)
        r["teardown"] = {"clean": False}
        out.append(("plus unclean teardown", run_e2e.score("S2", EXP["scenarios"]["S2"], r)["verdict"]))
        wrong = [k for k, v in out if k != "as ruled" and v.startswith("SUPERSEDED")]
        return bool(wrong) or not out[0][1].startswith("SUPERSEDED"), "score(): %s" % out
    attempt("RU-score", scoring)

    def lock():
        p = ROOT / "harness" / "e2e" / "rulings.json"
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        src = (ROOT / "harness" / "e2e" / "run_e2e.py").read_text()
        return h != run_e2e.RULINGS_SHA256, ("rulings.json sha256 %s, constant in run_e2e.py %s; the ruled set %s; "
                                             "the lock and the file are changed by the same commit (the constant is "
                                             "in the runner's source: %s)" % (
                                                 h[:16], run_e2e.RULINGS_SHA256[:16], sorted(run_e2e.RULED_SCENARIOS),
                                                 "RULINGS_SHA256 =" in src))
    attempt("RU-lock", lock)
    finish()


if __name__ == "__main__":
    main()
