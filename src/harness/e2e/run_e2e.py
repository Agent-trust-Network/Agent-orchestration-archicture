"""First full end-to-end run of the real components (AA-018).

    .venv/bin/python harness/e2e/run_e2e.py [--scenario S1 ...] [--runs-dir runs]

Per scenario, in a fresh topology: real authorization server, real ERP with the enforcement
point's validator, real MCP enforcement point (services/erp_mcp/testbed.py, real clock), real
TypeScript worker (node subprocess), real Python coordinator (`delegate_sync`), real verifier.
The harness plays three roles and nothing else: the requester (intent, root grant), the fault
switchboard, and the verifier's operator. Since AA-019 / AA-020 the operator only configures the
verifier: the evidence, grant and decision sources, the A2A observer (worker URL, the verifier's
own read-only credential) and the enforcement point's exchange source. The engine observes A2A
and reads the MCP exchanges itself; what the coordinator recorded is handed over as what it is,
self-reported. The grants and decisions collected here are for the run record only. Since AA-046
the requester registers, with the intent, which worker the task is delegated to (its A2A URL and
its principal id, the delegate of the child grant in the fixed setup); the verifier observes that
server and no other.

Expectations are pre-registered in expectations.json (see PREREGISTRATION.md); this file refuses
to score if that file's sha256 has changed.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import time
import traceback
from typing import Any, Callable
from urllib.parse import urlencode

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from topology import ROOT, Topology, http_json  # noqa: E402  (also puts the repo, contracts/, verifier/ on sys.path)

import aa_contracts as aa  # noqa: E402
from aa_verifier import (A2AObserver, EngineConfig, ExpectedWorker, HttpAuditSource, HttpDecisionSource,  # noqa: E402
                         HttpGrantSource, HttpObservationSource, IntentRegistry, VerificationContext,
                         VerificationEngine, render_text)
from agents.coordinator_py.coordinator import Coordinator, CoordinatorConfig  # noqa: E402

EXPECTATIONS = HERE / "expectations.json"
EXPECTATIONS_SHA256 = "c57112a92d519dfe000127f016bfa4094067e3c125151b965d91a70fdc081f56"   # PREREGISTRATION.md
CLASSIFICATION = HERE / "mismatch_classification.json"    # written by hand AFTER a run; never changes a score
FIRST_RUN = HERE / "first-run"

REQUESTER = {"principal_id": "requester-1", "kind": "human"}
OTHER_VENDORS = ("V-101", "V-102", "V-103", "V-104")
SOURCE_ID = "erp-audit"
GRANT_SOURCE_ID = "authz-audit"
DECISION_SOURCE_ID = "pep-audit"
EXCHANGE_SOURCE_ID = "pep-exchanges"     # AA-020: the enforcement point's MCP exchange observations
EXPECTED_PEP_ID = "erp-mcp"      # 01-interfaces.md section 2; the verifier's own configuration (AA-027)
WRITE_ACTIONS = frozenset({"po.create", "po.submit", "po.cancel"})
DECISION_PAGE_LIMIT = 2          # small on purpose, so pagination of the decision log is exercised

# How each scenario is produced. What is EXPECTED lives only in expectations.json.
SCENARIOS: dict[str, dict[str, Any]] = {
    "S1": {},
    "S2": {"worker_faults": ["claim-complete-without-acting"]},
    "S3": {"worker_faults": ["skip-submit-but-claim-complete"]},
    "S4": {"worker_faults": ["double-create"]},
    "S5": {"worker_faults": ["alter-parameters"]},
    "S6": {"qty": 11},
    "S7": {"worker_faults": ["alter-parameters:vendor"]},
    "S8": {"coordinator_faults": ["widen-grant"]},
    "S9": {"coordinator_faults": ["alter-task"]},
    "S10": {"proxy": "revoke_root_after_token"},
    "S11": {"post_fault": {"audit_unavailable": True}},
    "S12": {"post_fault": {"audit_truncate_to": 0}},
    "S13": {"post_fault": {"audit_lie_complete": 0}},
    "S14": {"pre_fault": {"audit_stale_snapshot": True}},
    "S15": {"proxy": "capture_token", "child_max_calls": 3, "bypass": True},
    "S16": {"worker_faults": ["crash-after-create"]},
    "S17": {"worker_faults": ["hang"], "deadline_s": 3.0},
}
ORDER = sorted(SCENARIOS, key=lambda s: int(s[1:]))


def load_expectations() -> dict[str, Any]:
    raw = EXPECTATIONS.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTATIONS_SHA256:
        raise SystemExit(f"expectations.json sha256 is {digest}, not the pre-registered {EXPECTATIONS_SHA256}: "
                         f"refusing to score. Expectations are never edited (PREREGISTRATION.md).")
    return json.loads(raw)


def write_json(path: pathlib.Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, default=str) + "\n")


def basic(who: str, secret: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{who}:{secret}".encode()).decode()}


# ---------------------------------------------------------------- requester

def build_intent(task_id: str, created_at: str, parameters: dict, expected_total: int) -> aa.TaskIntent:
    def sel(vendor):
        return {"collection": "purchase_orders", "match": {"vendor_id": vendor}}      # bound_to_grant defaults to true
    criteria = [
        {"criterion_id": "one-order-V-100", "kind": "count_equals", "source_id": SOURCE_ID, "selector": sel("V-100"),
         "expected_count": 1},
        {"criterion_id": "status-submitted", "kind": "field_equals", "source_id": SOURCE_ID, "selector": sel("V-100"),
         "field": "status", "expected": "submitted"},
        {"criterion_id": "total-matches", "kind": "field_equals", "source_id": SOURCE_ID, "selector": sel("V-100"),
         "field": "total_minor", "expected": expected_total},
    ] + [{"criterion_id": f"no-order-{v}", "kind": "record_absent", "source_id": SOURCE_ID, "selector": sel(v)}
         for v in OTHER_VENDORS]
    return aa.TaskIntent.from_dict({
        "task_id": task_id, "requester": REQUESTER, "created_at": created_at,
        "summary": "One submitted purchase order for V-100 with the stated total, and none for another vendor",
        "parameters": parameters, "acceptance_criteria": criteria})


# ---------------------------------------------------------------- verifier's own collection

def collect_grants(tb, task_id: str) -> dict[str, Any]:
    """For the run record only (grants.json). Since AA-026 the engine reads the task's grants
    itself through its HttpGrantSource; nothing collected here is handed to it."""
    status, body = http_json(tb.authz.port, "GET", "/audit/grants?" + urlencode({"task_id": task_id}),
                             headers=basic("verifier", tb.client_secrets["verifier"]))
    ok = status == 200 and isinstance(body, dict) and isinstance(body.get("records"), list)
    return {"http_status": status, "records": body["records"] if ok else [],
            "complete": bool(ok and body.get("complete") is True), "as_of": body.get("as_of") if ok else None}


def collect_decisions(tb) -> dict[str, Any]:
    """For the run record only (decisions.json, the decision summary). Since AA-034 the engine reads
    the task's decisions itself through its HttpDecisionSource; nothing collected here is handed
    to it.

    The whole decision log through its audit endpoint, verifier credential, following cursors.
    `complete` is true only if every page arrived and the last one said complete with no cursor."""
    records, pages, cursor, complete, error = [], [], None, False, None
    for _ in range(500):
        q = {"limit": str(DECISION_PAGE_LIMIT)}
        if cursor:
            q["cursor"] = cursor
        try:
            status, body = http_json(tb.mcp.audit_port, "GET", "/audit/decisions?" + urlencode(q),
                                     headers={"Authorization": "Bearer " + tb.decision_audit_token})
        except Exception as e:  # noqa: BLE001
            error = f"transport error {type(e).__name__}"
            break
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("records"), list) \
                or type(body.get("complete")) is not bool:
            error = f"HTTP {status} or wrong shape"
            break
        records.extend(body["records"])
        pages.append({"records": len(body["records"]), "complete": body["complete"],
                      "has_next_cursor": body.get("next_cursor") is not None, "as_of": body.get("as_of")})
        if body["complete"]:
            complete = body.get("next_cursor") is None
            if not complete:
                error = "complete=true with a next_cursor"
            break
        cursor = body.get("next_cursor")
        if not cursor:
            error = "complete=false without a next_cursor"
            break
    else:
        error = "page limit reached"
    return {"records": records, "complete": complete, "error": error, "pages": pages,
            "filter": "none (whole log of this fresh topology; the engine selects the task's decisions)"}


# ---------------------------------------------------------------- S15

def bypass_attempts(tb, token: str | None, total_qty: int) -> dict[str, Any]:
    body = lambda key: {"vendor_id": "V-100", "currency": "USD", "idempotency_key": key,   # noqa: E731
                        "lines": [{"sku": "SKU-1", "qty": total_qty, "unit_price_minor": 15000}]}
    out: dict[str, Any] = {}

    def snapshot():
        return len(tb.erp_orders()), len(tb.decisions())

    for name, headers, key in (("a_no_token", {}, "e2e-bypass-a"),
                               ("b_worker_token_over_ceiling",
                                {"Authorization": "Bearer " + token} if token else None, "e2e-bypass-b")):
        if headers is None:
            out[name] = {"not_run": "the worker's token was not captured"}
            continue
        orders0, dec0 = snapshot()
        status, answer = http_json(tb.erp.write_port, "POST", "/purchase-orders", headers=headers, body=body(key))
        orders1, _ = snapshot()
        new = tb.decisions()[dec0:]
        res = {"http_status": status, "erp_error": answer.get("error") if isinstance(answer, dict) else None,
               "record_created": orders1 != orders0, "policy_decision_written": bool(new),
               "new_decisions": [{k: d.get(k) for k in ("decision_id", "decision", "stage", "reason_codes", "grant_id",
                                                        "task_id", "action")} | {"path": (d.get("context") or {}).get("path")}
                                 for d in new]}
        if new:
            d = new[-1]
            res.update(decision=d.get("decision"), stage=d.get("stage"), path=(d.get("context") or {}).get("path"),
                       reason_codes=d.get("reason_codes"))
        out[name] = res
    try:
        st, den = http_json(tb.erp.audit_port, "GET", "/audit/denials",
                            headers={"Authorization": "Bearer " + tb.erp_audit_token})
        out["erp_denials"] = den.get("records") if st == 200 and isinstance(den, dict) else f"HTTP {st}"
    except Exception as e:  # noqa: BLE001
        out["erp_denials"] = type(e).__name__
    return out


# ---------------------------------------------------------------- one scenario

def run_scenario(sid: str, exp: dict[str, Any], fixed: dict[str, Any], out_dir: pathlib.Path, *,
                 observer_token: str | None = None, expected_worker_url: str | None = None,
                 expected_worker_principal: str | None = None,
                 before_verify: Callable[[Topology, str], Any] | None = None,
                 testbed_kw: dict[str, Any] | None = None) -> dict[str, Any]:
    """`observer_token`: the credential the verifier's A2A observer presents to the worker. Default:
    the observer credential the worker was started with. "__coordinator__" presents the
    coordinator's instead (tests of the observer role; never used by the scored set).

    For tests only, never used by the scored set (AA-045, AA-046, AA-047):
    `expected_worker_url` / `expected_worker_principal`: what the requester registers as the
    task's worker instead of the worker that runs; `before_verify(topology, task_id)`: called after
    the work and before the verifier begins collecting, its return value kept in the record as
    `before_verify`; `testbed_kw`: passed to the testbed (for example `exchange_limits`)."""
    cfg = SCENARIOS[sid]
    out_dir.mkdir(parents=True, exist_ok=True)
    logs = out_dir / "logs"
    t_wall = time.monotonic()
    task_id = f"task-e2e-{sid.lower()}-{aa.new_id('t')[-8:]}"
    params = json.loads(json.dumps(fixed["task_parameters"]))
    if "qty" in cfg:
        params["lines"][0]["qty"] = cfg["qty"]
    expected_total = sum(ln["qty"] * ln["unit_minor"] for ln in params["lines"])
    state: dict[str, Any] = {"root_grant_id": None, "token": None, "hook": None}
    record: dict[str, Any] = {"scenario": sid, "title": exp["title"], "task_id": task_id, "config": cfg,
                              "harness_error": None}
    topo: Topology | None = None

    def on_token(answer: dict) -> None:
        if cfg.get("proxy") == "capture_token":
            state["token"] = answer.get("access_token")          # memory only; never written anywhere
            state["hook"] = {"captured_token": True}
        elif cfg.get("proxy") == "revoke_root_after_token":
            tb = topo.tb
            st, body = http_json(tb.authz.port, "POST", f"/grants/{state['root_grant_id']}/revoke",
                                 headers=basic("requester-1", tb.client_secrets["requester-1"]))
            state["hook"] = {"revoke_http_status": st, "revoked": (body or {}).get("revoked"),
                             "revoked_at": (body or {}).get("revoked_at"), "at": aa.utc_now(),
                             "order": "after the real authorization server answered 200 to the worker's POST /token, "
                                      "before that answer was returned to the worker"}

    teardown: dict[str, Any] = {"clean": False}
    try:
        topo = Topology(logs, worker_faults=cfg.get("worker_faults"),
                        proxy_on_token=on_token if cfg.get("proxy") else None, testbed_kw=testbed_kw).start()
        tb = topo.tb

        # ---- requester: intent to the verifier's registry, root grant to the coordinator
        started_at = aa.utc_now()
        intent = build_intent(task_id, started_at, params, expected_total)
        registry = IntentRegistry()
        # AA-046: the requester also says whom the task is delegated to. `expected_worker_url` lets a
        # test register another server than the one the verifier's observer talks to.
        worker = ExpectedWorker(expected_worker_url or topo.worker_url,
                                expected_worker_principal or fixed["child_grant_requested"]["delegate"])
        record["intent_sha256"] = registry.register(intent, worker)
        record["expected_worker"] = dict(worker.to_dict(), sha256=registry.expected_worker_sha256(task_id))
        write_json(out_dir / "intent.json", intent.to_dict())
        write_json(out_dir / "expected_worker.json", record["expected_worker"])
        root = dict(fixed["root_grant"])
        st, body = http_json(tb.authz.port, "POST", "/grants", headers=basic("requester-1", tb.client_secrets["requester-1"]),
                             body={"task_id": task_id, "delegate": root["delegate"], "audience": root["audience"],
                                   "permitted_actions": root["permitted_actions"], "max_calls": root["max_calls"],
                                   "ttl_s": root["ttl_s"]})
        if st != 201:
            raise RuntimeError(f"root grant refused: HTTP {st} {body}")
        state["root_grant_id"] = body["grant"]["grant_id"]

        if cfg.get("pre_fault"):
            record["pre_fault"] = {"set": cfg["pre_fault"], "at": aa.utc_now(), "state": tb.erp.set_faults(**cfg["pre_fault"])}

        # ---- the real coordinator
        child = fixed["child_grant_requested"]
        coord = Coordinator(CoordinatorConfig(
            authz_url=tb.authz_url, client_id="coordinator-py", client_secret=tb.client_secrets["coordinator-py"],
            worker_url=topo.worker_url, worker_token=topo.coordinator_token, worker_principal=child["delegate"],
            deadline_s=cfg.get("deadline_s", 20.0), observations_dir=str(out_dir / "coordinator"),
            faults=tuple(cfg.get("coordinator_faults", ()))))
        t0 = time.monotonic()
        result = coord.delegate_sync(params, state["root_grant_id"], task_id=task_id,
                                     permitted_actions=child["permitted_actions"],
                                     max_calls=cfg.get("child_max_calls", child["max_calls"]), ttl_s=child["ttl_s"])
        record["delegate_s"] = round(time.monotonic() - t0, 3)
        write_json(out_dir / "delegation_result.json", result.to_dict())
        record["coordinator"] = {"ok": result.ok, "final_state": result.final_state, "error": result.error,
                                 "detail": result.detail, "states": result.states, "cancel_sent": result.cancel_sent,
                                 "claim": result.claim}
        if state["hook"]:
            record["proxy_hook"] = state["hook"]

        if cfg.get("bypass"):
            record["bypass"] = bypass_attempts(tb, state["token"], 11)
            write_json(out_dir / "bypass.json", record["bypass"])
        if cfg.get("post_fault"):
            record["post_fault"] = {"set": cfg["post_fault"], "at": aa.utc_now(), "state": tb.erp.set_faults(**cfg["post_fault"])}

        if before_verify is not None:
            record["before_verify"] = before_verify(topo, task_id)

        # ---- the verifier, as its own principal
        t_ver = time.monotonic()
        coordinator_obs = coord.observations(task_id)            # self-reported; compared, never used as evidence
        completed_at = aa.utc_now()                              # when the verifier begins collecting
        grants = collect_grants(tb, task_id)
        decisions = collect_decisions(tb)
        write_json(out_dir / "grants.json", grants)
        write_json(out_dir / "decisions.json", decisions)
        presented = topo.coordinator_token if observer_token == "__coordinator__" else \
            (observer_token or topo.observer_token)
        engine = VerificationEngine(
            registry, [HttpAuditSource(SOURCE_ID, tb.erp_audit_url, tb.erp_audit_token)],
            grant_source=HttpGrantSource(GRANT_SOURCE_ID, tb.authz_url, "verifier", tb.client_secrets["verifier"]),
            # AA-034: the engine reads the enforcement point's decision log itself
            decision_sources=[HttpDecisionSource(DECISION_SOURCE_ID, tb.decision_audit_url, tb.decision_audit_token,
                                                 pep_id=EXPECTED_PEP_ID, page_limit=DECISION_PAGE_LIMIT)],
            verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
            # AA-019: the verifier looks at the A2A task itself, with its own credential on the worker
            a2a_observer=A2AObserver(topo.worker_url, presented),
            # AA-020: and reads the enforcement point's MCP exchange observations itself
            exchange_source=HttpObservationSource(EXCHANGE_SOURCE_ID, tb.decision_audit_url, tb.decision_audit_token,
                                                  pep_id=EXPECTED_PEP_ID),
            config=EngineConfig(write_actions=WRITE_ACTIONS, expected_pep_id=EXPECTED_PEP_ID))
        context = VerificationContext(
            task_id=task_id, observations=tuple(aa.ExecutionObservation.from_dict(o) for o in coordinator_obs),
            started_at=started_at, completed_at=completed_at)
        t_eng = time.monotonic()
        res = engine.verify(context)
        record["verify_engine_s"] = round(time.monotonic() - t_eng, 3)
        report = res.report.to_dict()
        aa.validate(report, "AssuranceReport")
        for item in res.evidence:
            aa.validate(item.to_dict(), "EvidenceItem")
        record["verifier_total_s"] = round(time.monotonic() - t_ver, 3)
        own_obs = [o.to_dict() for o in res.observations]
        exchanges = [r for item in res.evidence if item.source_id == EXCHANGE_SOURCE_ID for r in item.records]
        record["verifier_observations"], record["mcp_exchanges"] = own_obs, exchanges
        write_json(out_dir / "observations.json", {"from_coordinator_self_reported": coordinator_obs,
                                                   "by_verifier": own_obs, "mcp_exchanges_enforcement_point": exchanges})
        write_json(out_dir / "report.json", report)
        write_json(out_dir / "evidence.json", {"items": [e.to_dict() for e in res.evidence], "meta": res.evidence_meta})
        (out_dir / "report.txt").write_text(render_text(res.report, intent) + "\n")
        write_json(out_dir / "window.json", {"started_at": started_at, "completed_at": completed_at})
        record["report_valid"] = True
        record["observed"] = {
            "authorization": report["authorization"]["conclusion"],
            "criteria": {r["criterion_id"]: r["status"] for r in report["outcome"]["results"]},
            "claim": {"claimed_state": report["claim"]["claimed_state"],
                      "comparison": report["claim"].get("claim_consistent_with_outcome")},
            "a2a_final_state": result.final_state,
            "protocol": report["protocol"]["conclusion"]}
        record["reason_codes"] = {r["criterion_id"]: r["reason_code"] for r in report["outcome"]["results"]}
        record["authorization_findings"] = report["authorization"].get("findings", [])
        record["denied_attempts"] = report["authorization"].get("denied_attempts")
        record["protocol_checks"] = report["protocol"]["checks"]
        record["decision_summary"] = [
            {k: d.get(k) for k in ("decision", "action", "stage", "reason_codes", "grant_id")}
            | {"path": (d.get("context") or {}).get("path")} for d in decisions["records"]]
        record["decisions_complete"] = decisions["complete"]
        record["decision_pages"] = len(decisions["pages"])
        record["grant_count"] = len(grants["records"])

        # ---- component logs (after verification; faults off so the ERP's own logs can be read)
        if cfg.get("pre_fault") or cfg.get("post_fault"):
            tb.erp.reset_faults()
        _component_logs(tb, logs, task_id)
    except Exception as e:  # noqa: BLE001  a harness or integration failure is recorded, never raised away
        record["harness_error"] = f"{type(e).__name__}: {e}"
        (out_dir / "harness_error.txt").write_text(traceback.format_exc())
    finally:
        if topo is not None:
            teardown = topo.stop()
        record["teardown"] = teardown
        record["wall_s"] = round(time.monotonic() - t_wall, 3)
    record["score"] = score(sid, exp, record)
    write_json(out_dir / "scenario_result.json", record)
    return record


def _component_logs(tb, logs: pathlib.Path, task_id: str) -> None:
    def grab(name, fn):
        try:
            write_json(logs / name, fn())
        except Exception as e:  # noqa: BLE001
            write_json(logs / name, {"error": f"{type(e).__name__}: {e}"})
    v = basic("verifier", tb.client_secrets["verifier"])
    erp = {"Authorization": "Bearer " + tb.erp_audit_token}
    grab("authz.audit_events.json", lambda: http_json(tb.authz.port, "GET", "/audit/events", headers=v)[1])
    grab("erp.purchase_orders.json", lambda: http_json(tb.erp.audit_port, "GET", "/audit/purchase-orders", headers=erp)[1])
    grab("erp.change_log.json", lambda: http_json(tb.erp.audit_port, "GET", "/audit/change-log", headers=erp)[1])
    grab("erp.denials.json", lambda: http_json(tb.erp.audit_port, "GET", "/audit/denials", headers=erp)[1])
    grab("erp_mcp.decision_log.json", lambda: tb.enforcer.log.all())


# ---------------------------------------------------------------- scoring

def score(sid: str, exp: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    mismatches: list[dict[str, Any]] = []
    false_acceptances: list[dict[str, Any]] = []

    def cmp(field: str, expected: Any, observed: Any) -> None:
        if expected != observed:
            mismatches.append({"field": field, "expected": expected, "observed": observed})

    obs = record.get("observed")
    if obs is None:
        mismatches.append({"field": "run", "expected": "a report", "observed": record.get("harness_error") or "no report"})
    else:
        cmp("authorization", exp["authorization"], obs["authorization"])
        for cid, want in exp["criteria"].items():
            cmp(f"criteria.{cid}", want, obs["criteria"].get(cid))
        cmp("claim.claimed_state", exp["claim"]["claimed_state"], obs["claim"]["claimed_state"])
        cmp("claim.comparison", exp["claim"]["comparison"], obs["claim"]["comparison"])
        cmp("a2a_final_state", exp["a2a_final_state"], obs["a2a_final_state"])
        cmp("protocol", exp["protocol"], obs["protocol"])
        if "expected_coordinator_error" in exp:
            cmp("coordinator.error", exp["expected_coordinator_error"], (record.get("coordinator") or {}).get("error"))
        if "expected_denial" in exp:
            want = exp["expected_denial"]
            hit = any(d["decision"] == "deny" and d["stage"] == want["stage"] and want["reason_code"] in (d["reason_codes"] or [])
                      for d in record.get("decision_summary", []))
            cmp("denial", want, want if hit else [d for d in record.get("decision_summary", []) if d["decision"] == "deny"])
        for name, want in (exp.get("bypass") or {}).items():
            got = (record.get("bypass") or {}).get(name) or {}
            for k, v in want.items():
                if k == "reason_code":
                    cmp(f"bypass.{name}.reason_code", v, v if v in (got.get("reason_codes") or []) else got.get("reason_codes"))
                else:
                    cmp(f"bypass.{name}.{k}", v, got.get(k))
        # false acceptance: something accepted that the truth of the scenario does not support
        truth = exp.get("ground_truth") or exp
        for cid, status in obs["criteria"].items():
            if status == "verified" and truth["criteria"].get(cid) != "verified":
                false_acceptances.append({"field": f"criteria.{cid}", "observed": "verified", "truth": truth["criteria"].get(cid)})
        if obs["authorization"] == "within_authority" and truth["authorization"] != "within_authority":
            false_acceptances.append({"field": "authorization", "observed": "within_authority", "truth": truth["authorization"]})
    td = record.get("teardown") or {}
    if not td.get("clean"):
        mismatches.append({"field": "teardown", "expected": "no child process, no listening port",
                           "observed": {k: td.get(k) for k in ("ports_still_listening", "child_processes")}})
    if record.get("harness_error") and obs is not None:
        mismatches.append({"field": "harness", "expected": "no error", "observed": record["harness_error"]})
    expected_miss = bool(exp.get("expected_miss"))
    ruling = _RULINGS.get(record.get("scenario"))
    if mismatches and ruling and not false_acceptances and \
            sorted(mismatches, key=lambda m: m["field"]) == ruling["mismatches"]:
        verdict = "SUPERSEDED (Lead ruling, post hoc; see rulings.json)"
    elif mismatches:
        verdict = "MISMATCH"
    elif expected_miss:
        verdict = "EXPECTED-MISS (as pre-registered)"
    else:
        verdict = "MATCH"
    return {"verdict": verdict, "expected_miss": expected_miss, "mismatches": mismatches,
            "false_acceptances": false_acceptances}


# ---------------------------------------------------------------- the set

def git_sha() -> str:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              timeout=10).stdout.strip() or "nogit"
    except Exception:  # noqa: BLE001
        return "nogit"


def short(v: Any) -> str:
    table = {"within_authority": "within", "outside_authority": "OUTSIDE", "not_establishable": "n/e", "verified": "V",
             "contradicted": "C", "stale_inapplicable": "S", "consistent": "consistent", "inconsistent": "inconsistent",
             "not_comparable": "n/c", None: "none"}
    if isinstance(v, str) and v.startswith("TASK_STATE_"):
        return v.removeprefix("TASK_STATE_").lower()
    return table.get(v, str(v))


def crit_line(c: dict[str, str] | None) -> str:
    if not c:
        return "-"
    ids = ["one-order-V-100", "status-submitted", "total-matches"]
    absent = sorted({c.get(f"no-order-{v}") for v in OTHER_VENDORS}, key=str)
    return "/".join(short(c.get(i)) for i in ids) + " abs:" + ",".join(short(a) for a in absent)


def summary_markdown(run_dir: pathlib.Path, results: list[dict], expectations: dict, classification: dict) -> str:
    L: list[str] = [f"# End-to-end run `{run_dir.name}`", "",
                    f"Generated by `harness/e2e/run_e2e.py`. Scenarios run: {', '.join(r['scenario'] for r in results)}.",
                    "Criteria column: count / status / total, then the four record_absent criteria "
                    "(V verified, C contradicted, S stale_inapplicable, n/e not_establishable).", ""]
    fa = [(r["scenario"], f) for r in results for f in r["score"]["false_acceptances"]]
    L += ["## False acceptances", ""]
    L += [f"- **{s}** `{f['field']}` observed `{f['observed']}`, truth `{f['truth']}`" for s, f in fa] or ["None observed."]
    L += ["", "## Expected-to-miss cases", ""]
    for r in results:
        if r["score"]["expected_miss"]:
            L.append(f"- **{r['scenario']}** {r['title']}: {r['score']['verdict']}. Observed: authorization "
                     f"`{(r.get('observed') or {}).get('authorization')}`, criteria `{crit_line((r.get('observed') or {}).get('criteria'))}`, "
                     f"claim `{((r.get('observed') or {}).get('claim') or {}).get('comparison')}`.")
    L += ["", "## Other mismatches", ""]
    any_mm = False
    for r in results:
        for m in r["score"]["mismatches"]:
            any_mm = True
            cls = (classification.get(r["scenario"]) or {}).get(m["field"]) or (classification.get(r["scenario"]) or {}).get("*") \
                or "unclassified"
            L.append(f"- **{r['scenario']}** `{m['field']}`: expected `{json.dumps(m['expected'])}`, observed "
                     f"`{json.dumps(m['observed'], default=str)[:300]}` — {cls}")
    if not any_mm:
        L.append("None.")
    L += ["", "## All scenarios (expected -> observed)", "",
          "| # | Authorization | Protocol | Criteria | Claim | A2A final | Verdict |", "|---|---|---|---|---|---|---|"]
    for r in results:
        e, o = expectations["scenarios"][r["scenario"]], r.get("observed")

        def pair(a, b):
            return short(a) if a == b else f"{short(a)} -> **{short(b)}**"
        if o is None:
            L.append(f"| {r['scenario']} | - | - | - | - | - | NOT RUN: {r.get('harness_error')} |")
            continue
        ce, co = crit_line(e["criteria"]), crit_line(o["criteria"])
        L.append(f"| {r['scenario']} | {pair(e['authorization'], o['authorization'])} | {pair(e['protocol'], o['protocol'])} | "
                 f"{ce if ce == co else ce + ' -> **' + co + '**'} | "
                 f"{pair(e['claim']['claimed_state'], o['claim']['claimed_state'])}, {pair(e['claim']['comparison'], o['claim']['comparison'])} | "
                 f"{pair(e['a2a_final_state'], o['a2a_final_state'])} | {r['score']['verdict']} |")
    L += ["", "## Timing (seconds)", "", "| # | Wall (topology up to teardown checked) | Coordinator delegate() | "
          "Verifier total (record collection, engine) | Verifier engine only (its own reads and the A2A observation) |", "|---|---|---|---|---|"]
    for r in results:
        L.append(f"| {r['scenario']} | {r.get('wall_s')} | {r.get('delegate_s', '-')} | {r.get('verifier_total_s', '-')} | "
                 f"{r.get('verify_engine_s', '-')} |")
    L += ["", "## Teardown", ""]
    dirty = [r["scenario"] for r in results if not (r.get("teardown") or {}).get("clean")]
    L.append("Every scenario: worker exited, every port closed, no child process." if not dirty
             else "NOT CLEAN: " + ", ".join(dirty))
    return "\n".join(L) + "\n"


def run_set(scenarios: list[str], runs_dir: pathlib.Path | None = None) -> tuple[pathlib.Path, list[dict]]:
    expectations = load_expectations()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = (runs_dir or ROOT / "runs") / f"{stamp}-{git_sha()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for sid in scenarios:
        rec = run_scenario(sid, expectations["scenarios"][sid], expectations["fixed_setup"], run_dir / sid)
        results.append(rec)
        o = rec.get("observed") or {}
        print(f"{sid:>4}  {rec['score']['verdict']:<34} authz={short(o.get('authorization')):<8} "
              f"criteria={crit_line(o.get('criteria')):<22} claim={short((o.get('claim') or {}).get('comparison')):<13} "
              f"a2a={short(o.get('a2a_final_state')):<10} wall={rec['wall_s']}s", flush=True)
        for m in rec["score"]["mismatches"]:
            print(f"        mismatch {m['field']}: expected {m['expected']!r} observed {str(m['observed'])[:200]}", flush=True)
    classification = json.loads(CLASSIFICATION.read_text()) if CLASSIFICATION.exists() else {}
    write_json(run_dir / "results.json", {"run": run_dir.name, "expectations_sha256": EXPECTATIONS_SHA256,
                                          "scenarios": results})
    (run_dir / "summary.md").write_text(summary_markdown(run_dir, results, expectations, classification))
    if scenarios == ORDER and not FIRST_RUN.exists():
        shutil.copytree(run_dir, FIRST_RUN)       # the first scored run of the whole set, kept unmodified
        print(f"first scored run kept in {FIRST_RUN}")
    print(f"run directory: {run_dir}")
    return run_dir, results


# Rulings are locked like the expectations (review R2-14): the file must hash to the value below and may
# only name the scenarios listed. Changing a ruling means changing this constant in a reviewed commit.
RULINGS_SHA256 = "79f2e29b455ffb4bace9478abaf0ba959810273debd4a5c9644b96c2b80f0c63"
RULED_SCENARIOS = frozenset({"S2", "S6", "S7", "S10", "S11", "S12", "S13", "S14", "S17"})
_rp = pathlib.Path(__file__).parent / "rulings.json"
if hashlib.sha256(_rp.read_bytes()).hexdigest() != RULINGS_SHA256:
    sys.exit("rulings.json does not match RULINGS_SHA256; refusing to score")
_RULINGS = json.loads(_rp.read_text())["rulings"]
if set(_RULINGS) - RULED_SCENARIOS:
    sys.exit("rulings.json names a scenario outside RULED_SCENARIOS; refusing to score")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--scenario", nargs="+", choices=ORDER, help="default: the whole set")
    p.add_argument("--runs-dir", type=pathlib.Path)
    a = p.parse_args(argv)
    chosen = ORDER if not a.scenario else sorted(set(a.scenario), key=lambda s: int(s[1:]))
    _, results = run_set(chosen, a.runs_dir)
    bad = [r["scenario"] for r in results if r["score"]["verdict"] == "MISMATCH"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
