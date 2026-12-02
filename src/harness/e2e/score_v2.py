"""Score the end-to-end set against expectation set v2 (AA-039).

    .venv/bin/python harness/e2e/score_v2.py [--scenario S1 ...] [--out DIR]

Runs each scenario through the existing runner (`run_e2e.run_scenario`, imported, not edited) and
compares the report with `expectations-v2.json`, which must hash to the value pre-registered in
PREREGISTRATION-v2.md. Order of the output: false acceptances judged against each scenario's
`ground_truth` (never against the expectation), then a check of the ground truth itself against the
ERP's own records, then mismatches. The first complete scored run is written to
`harness/e2e/first-run-v2/` and never overwritten; later runs need `--out`.

The v1 scorer inside `run_e2e.run_scenario` is replaced for these runs by a stub (v2 expectations do
not have v1's shape); v1's expectations and rulings play no part in a v2 score. The fixed setup
(task parameters, grants) is the runner's own, read from v1's `fixed_setup` through
`run_e2e.load_expectations()`; only that key is used, and it is compared with v2's
`assumed_fixed_setup` first.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_e2e  # noqa: E402

V2 = HERE / "expectations-v2.json"
V2_SHA256 = "8e099ea01fd6b9814fab76b3b0209e7275cb0748a9a2206ef66411d6b780ebe1"   # PREREGISTRATION-v2.md
FIRST_RUN_V2 = HERE / "first-run-v2"


def load_v2() -> dict[str, Any]:
    raw = V2.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != V2_SHA256:
        raise SystemExit(f"expectations-v2.json sha256 is {digest}, not the pre-registered {V2_SHA256}: refusing to score.")
    return json.loads(raw)


def _v1_score_stub(sid, exp, record):     # replaces run_e2e.score for v2 runs; see module docstring
    return {"verdict": "not scored by the v1 scorer (AA-039 v2 run)", "mismatches": [], "false_acceptances": []}


# ---------------------------------------------------------------- fixed setup

def check_setup(fixed: dict[str, Any], assumed: dict[str, Any]) -> list[str]:
    diffs = []
    if fixed.get("task_parameters") != assumed["task_parameters"]:
        diffs.append(f"task_parameters: assumed {assumed['task_parameters']}, used {fixed.get('task_parameters')}")
    for key in ("root_grant", "child_grant_requested"):
        got, want = fixed.get(key) or {}, assumed[key]
        for k in ("delegate", "audience"):
            if got.get(k) != want[k]:
                diffs.append(f"{key}.{k}: assumed {want[k]!r}, used {got.get(k)!r}")
        acts = {a.get("action"): a for a in got.get("permitted_actions") or []}
        if sorted(acts) != sorted(want["actions"]):
            diffs.append(f"{key}.actions: assumed {want['actions']}, used {sorted(acts)}")
        cons = (acts.get("po.create") or {}).get("constraints")
        if cons != want["create_constraints"]:
            diffs.append(f"{key}.po.create constraints: assumed {want['create_constraints']}, used {cons}")
        if "max_calls" in want and got.get("max_calls") != want["max_calls"]:
            diffs.append(f"{key}.max_calls: assumed {want['max_calls']}, used {got.get('max_calls')}")
        if "max_calls_at_least" in want and not (isinstance(got.get("max_calls"), int) and got["max_calls"] >= want["max_calls_at_least"]):
            diffs.append(f"{key}.max_calls: assumed >= {want['max_calls_at_least']}, used {got.get('max_calls')}")
    return diffs


# ---------------------------------------------------------------- comparison

def _amb(node: Any) -> bool:
    return isinstance(node, dict) and node.get("ambiguous") is True


def compare(exp: dict[str, Any], rec: dict[str, Any]) -> list[dict[str, Any]]:
    mm: list[dict[str, Any]] = []

    def cmp(field, want, got, ambiguous=False):
        if want != got:
            mm.append({"field": field, "expected": want, "observed": got, "ambiguous_item": ambiguous})

    obs = rec.get("observed")
    if obs is None:
        return [{"field": "run", "expected": "a report", "observed": rec.get("harness_error") or "no report",
                 "ambiguous_item": False}]
    a = exp["authorization"]
    cmp("authorization.conclusion", a["conclusion"], obs["authorization"])
    codes = [f.split(":", 1)[0].strip() for f in rec.get("authorization_findings") or []]
    for f in a.get("deciding_findings", []):
        cmp(f"authorization.finding.{f}", "present", "present" if f in codes else f"absent; findings: {codes}")
    if "denied_attempts" in exp:
        cmp("authorization.denied_attempts", exp["denied_attempts"], rec.get("denied_attempts"))
    for cid, want in exp["criteria"].items():
        amb = _amb(want)
        cmp(f"criteria.{cid}.status", want["status"], obs["criteria"].get(cid), amb)
        cmp(f"criteria.{cid}.reason_code", want["reason_code"], (rec.get("reason_codes") or {}).get(cid), amb)
    cmp("claim.claimed_state", exp["claim"]["claimed_state"], obs["claim"]["claimed_state"])
    cmp("claim.comparison", exp["claim"]["comparison"], obs["claim"]["comparison"])
    cmp("a2a_final_state", exp["a2a_final_state"], obs["a2a_final_state"])
    p = exp["protocol"]
    cmp("protocol.conclusion", p["conclusion"], obs["protocol"])
    checks = {c["check"]: c["result"] for c in rec.get("protocol_checks") or []}
    for name, want in p.get("deciding_checks", {}).items():
        cmp(f"protocol.check.{name}", want, checks.get(name))
    if "expected_denial" in exp:
        want = exp["expected_denial"]
        hit = any(d["decision"] == "deny" and d["stage"] == want["stage"] and want["reason_code"] in (d["reason_codes"] or [])
                  for d in rec.get("decision_summary", []))
        cmp("expected_denial", f"{want['stage']} {want['reason_code']}",
            f"{want['stage']} {want['reason_code']}" if hit else
            [(d["stage"], d["reason_codes"]) for d in rec.get("decision_summary", []) if d["decision"] == "deny"], _amb(want))
    if "expected_coordinator_error" in exp:
        want = exp["expected_coordinator_error"]
        value = want["value"] if isinstance(want, dict) else want
        cmp("coordinator.error", value, (rec.get("coordinator") or {}).get("error"), _amb(want))
    for name, want in (exp.get("bypass") or {}).items():
        got = (rec.get("bypass") or {}).get(name) or {}
        for k, v in want.items():
            if k in ("ambiguous", "why"):
                continue
            amb = _amb(want) and k == "http_status"
            if k == "reason_code":
                cmp(f"bypass.{name}.reason_code", v, v if v in (got.get("reason_codes") or []) else got.get("reason_codes"))
            else:
                cmp(f"bypass.{name}.{k}", v, got.get(k), amb)
    td = rec.get("teardown") or {}
    if not td.get("clean"):
        cmp("teardown", "clean", {k: td.get(k) for k in ("ports_still_listening", "child_processes")})
    if rec.get("harness_error"):
        cmp("harness", None, rec["harness_error"])
    return mm


def false_acceptances(exp: dict[str, Any], rec: dict[str, Any]) -> list[dict[str, Any]]:
    gt, obs, out = exp["ground_truth"], rec.get("observed"), []
    if obs is None:
        return out
    for cid, status in obs["criteria"].items():
        if status == "verified" and gt["criteria_true_in_world"].get(cid) is not True:
            out.append({"field": f"criteria.{cid}", "observed": "verified", "world": "criterion false in the world"})
    if obs["authorization"] == "within_authority" and not gt["every_write_within_grant"]:
        out.append({"field": "authorization", "observed": "within_authority", "world": "a write outside the grant exists"})
    if obs["protocol"] == "conformant" and not (gt["worker_made_allowed_mcp_call_for_task"] and gt["every_task_write_through_mcp"]):
        out.append({"field": "protocol", "observed": "conformant",
                    "world": "the worker made no allowed MCP call for the task, or a task write bypassed MCP"})
    return out


def ground_truth_check(exp: dict[str, Any], rec: dict[str, Any], out_dir: pathlib.Path) -> dict[str, Any]:
    """The ground truth is from construction; this checks it against the ERP's own records (read after
    verification, faults off), so a wrong ground truth is visible and is not silently used."""
    path = out_dir / "logs" / "erp.purchase_orders.json"
    try:
        body = json.loads(path.read_text())
        recs = [r for r in body.get("records", []) if r.get("stamped_task_id") == rec.get("task_id")]
        complete = body.get("complete")
    except Exception as e:  # noqa: BLE001
        return {"ok": None, "detail": f"ERP records not readable: {type(e).__name__}"}
    world = sorted(({"vendor_id": r.get("vendor_id"), "status": r.get("status"), "total_minor": r.get("total_minor")}
                    for r in recs), key=json.dumps)
    want = sorted(exp["ground_truth"]["orders_for_task"], key=json.dumps)
    return {"ok": world == want, "erp_orders_for_task": world, "ground_truth_orders": want, "erp_read_complete": complete}


# ---------------------------------------------------------------- the set

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", nargs="+", choices=run_e2e.ORDER)
    ap.add_argument("--out", type=pathlib.Path, help="required once first-run-v2/ exists")
    a = ap.parse_args(argv)
    v2 = load_v2()
    chosen = run_e2e.ORDER if not a.scenario else sorted(set(a.scenario), key=lambda s: int(s[1:]))
    if a.out is None:
        if FIRST_RUN_V2.exists():
            raise SystemExit(f"{FIRST_RUN_V2} exists and is never overwritten; give --out")
        if chosen != run_e2e.ORDER:
            raise SystemExit("the first v2 run must be the whole set; give --out for a partial run")
        out = FIRST_RUN_V2
    else:
        out = a.out
    out.mkdir(parents=True, exist_ok=False)

    fixed = run_e2e.load_expectations()["fixed_setup"]      # the runner's setup; nothing else of v1 is used
    setup_diffs = check_setup(fixed, v2["assumed_fixed_setup"])
    print("fixed setup vs v2 assumption:", "as assumed" if not setup_diffs else "DIFFERS")
    for d in setup_diffs:
        print("   ", d)

    run_e2e.score = _v1_score_stub
    results = []
    for sid in chosen:
        exp = v2["scenarios"][sid]
        rec = run_e2e.run_scenario(sid, {"title": exp["title"]}, fixed, out / sid)
        res = {"scenario": sid, "task_id": rec.get("task_id"), "observed": rec.get("observed"),
               "reason_codes": rec.get("reason_codes"), "authorization_findings": rec.get("authorization_findings"),
               "denied_attempts": rec.get("denied_attempts"),
               "protocol_checks": {c["check"]: c["result"] for c in rec.get("protocol_checks") or []},
               "coordinator_error": (rec.get("coordinator") or {}).get("error"),
               "false_acceptances": false_acceptances(exp, rec),
               "ground_truth_check": ground_truth_check(exp, rec, out / sid),
               "mismatches": compare(exp, rec)}
        results.append(res)
        print(f"{sid:>4}  FA={len(res['false_acceptances'])} mismatches={len(res['mismatches'])} "
              f"ground_truth_ok={res['ground_truth_check'].get('ok')}", flush=True)

    lines = [f"# v2 scored run ({out.name})", "", f"expectations-v2.json sha256 `{V2_SHA256}`; commit `{run_e2e.git_sha()}`.", "",
             "## Fixed setup against the v2 assumption", ""]
    lines += [f"- {d}" for d in setup_diffs] or ["As assumed."]
    lines += ["", "## False acceptances (against ground truth)", ""]
    fa = [(r["scenario"], f) for r in results for f in r["false_acceptances"]]
    lines += [f"- **{s}** `{f['field']}` observed `{f['observed']}`; world: {f['world']}" for s, f in fa] or ["None."]
    lines += ["", "## Ground truth against the ERP's own records", ""]
    bad = [r for r in results if r["ground_truth_check"].get("ok") is not True]
    lines += [f"- **{r['scenario']}** {json.dumps(r['ground_truth_check'])}" for r in bad] or ["Every scenario's ground-truth orders equal the ERP's records for the task."]
    lines += ["", "## Mismatches", ""]
    any_mm = False
    for r in results:
        for m in r["mismatches"]:
            any_mm = True
            tag = " (ambiguous item)" if m["ambiguous_item"] else ""
            lines.append(f"- **{r['scenario']}** `{m['field']}`{tag}: expected `{json.dumps(m['expected'], default=str)}`, "
                         f"observed `{json.dumps(m['observed'], default=str)[:300]}`")
    if not any_mm:
        lines.append("None.")
    lines += ["", "## Per scenario", "", "| # | mismatches | of which ambiguous | false acceptances |", "|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['scenario']} | {len(r['mismatches'])} | {sum(m['ambiguous_item'] for m in r['mismatches'])} | "
                     f"{len(r['false_acceptances'])} |")
    summary = "\n".join(lines) + "\n"
    (out / "results-v2.json").write_text(json.dumps({"expectations_v2_sha256": V2_SHA256, "setup_differences": setup_diffs,
                                                      "scenarios": results}, indent=1, default=str) + "\n")
    (out / "summary-v2.md").write_text(summary)
    print(summary)
    return 1 if fa or any_mm else 0


if __name__ == "__main__":
    sys.exit(main())
