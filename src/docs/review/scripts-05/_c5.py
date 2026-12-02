"""Shared plumbing for the AA-012 round-5 review scripts. Run from the repository root:

    .venv/bin/python docs/review/scripts-05/<script>.py

    PASS <id>  the control held / honest work was reported correctly
    FAIL <id>  the attack succeeded (a wrong or misleading conclusion, verification denied, honest work failed)
    INFO <id>  a measurement; never changes the exit code
Exit code 1 if any line is FAIL.

Two ways to a stack, both the real components on ephemeral loopback ports with the real clock:
  * `run_s1(...)`: harness/e2e/run_e2e.run_scenario for the honest scenario S1, unmodified (real
    coordinator, real Node worker, the requester registering the expected worker exactly as the
    harness does); attacks run in its `before_verify` hook with the credentials of the party they play.
  * `RealStack` (verifier/tests/realstack.py) + `engine_for(...)`: the testbed with the engine wired
    exactly as run_e2e.py wires it at e2eb83d, including `registry.register(intent, ExpectedWorker(...))`,
    with the reviewer's own dishonest A2A server (liar_worker.py) as the registered worker.
"""
from __future__ import annotations

import base64
import http.client as _hc
import json
import pathlib
import sys
import tempfile
import time
import traceback
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[3]
for p in (str(ROOT / "verifier"), str(ROOT / "contracts"), str(ROOT), str(ROOT / "harness" / "e2e")):
    if p not in sys.path:
        sys.path.insert(0, p)

import aa_contracts as aa  # noqa: E402
from aa_verifier import (A2AObserver, EngineConfig, ExpectedWorker, HttpAuditSource, HttpDecisionSource,  # noqa: E402
                         HttpGrantSource, HttpObservationSource, IntentRegistry, VerificationContext,
                         VerificationEngine, render_text)
from verifier.tests.realstack import RealStack, seven_criteria, WORKER_ACTIONS, ROOT_ACTIONS  # noqa: E402,F401

PEP = "erp-mcp"
SOURCE = "erp-audit"
WRITES = frozenset({"po.create", "po.submit", "po.cancel"})
HOST = "127.0.0.1"
MCP_VERSION = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": MCP_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "r5", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {}}

_results: list[tuple[str, str, str]] = []


def report(attack_id: str, bad: bool | None, detail: str = "") -> None:
    tag = "INFO" if bad is None else "FAIL" if bad else "PASS"
    _results.append((attack_id, tag, detail))
    print("%s %-6s %s" % (tag, attack_id, detail), flush=True)


def attempt(attack_id: str, fn) -> None:
    try:
        bad, detail = fn()
    except Exception as exc:  # noqa: BLE001
        tb = traceback.extract_tb(exc.__traceback__)[-1]
        report(attack_id, True, "CRASH %s: %s (%s:%d)" % (type(exc).__name__, str(exc)[:300],
                                                          pathlib.Path(tb.filename).name, tb.lineno))
        return
    report(attack_id, bad, detail)


def finish() -> None:
    bad = [r for r in _results if r[1] == "FAIL"]
    print("\n%d case(s) run, %d FAIL: %s" % (len(_results), len(bad), ", ".join(r[0] for r in bad) or "none"))
    sys.exit(1 if bad else 0)


def http(port: int, method: str, path: str, headers: dict | None = None, body: Any = None, raw: bytes | None = None,
         timeout: float = 10.0) -> tuple[int, Any]:
    conn = _hc.HTTPConnection(HOST, port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        got = resp.read()
        try:
            return resp.status, (json.loads(got) if got else None)
        except ValueError:
            return resp.status, got[:300]
    finally:
        conn.close()


def mcp_post(port: int, token: str | None, payload: dict, *, version: str | None = MCP_VERSION,
             extra: dict | None = None) -> int:
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token is not None:
        hdrs["Authorization"] = "Bearer " + token
    if version is not None:
        hdrs["MCP-Protocol-Version"] = version
    if payload.get("method"):
        hdrs["Mcp-Method"] = payload["method"]
    if payload.get("method") == "tools/call":
        hdrs["Mcp-Name"] = payload["params"]["name"]
    hdrs.update(extra or {})
    return http(port, "POST", "/mcp", hdrs, raw=json.dumps(payload).encode())[0]


def tools_list(port: int, token: str, version: str = MCP_VERSION) -> int:
    meta = dict(META, **{"io.modelcontextprotocol/protocolVersion": version})
    return mcp_post(port, token, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta}},
                    version=version)


def oversized_token_request(port: int, n: int = 12000) -> int:
    """No credential: a bearer 'token' of n bytes 0xFF. JSON-escaped for introspection it is 6n bytes,
    over the authorization server's 64 KiB body limit, so introspection answers 400."""
    c = _hc.HTTPConnection(HOST, port, timeout=10)
    try:
        c.putrequest("POST", "/mcp")
        c.putheader("Authorization", b"Bearer " + b"\xff" * n)
        c.putheader("Content-Type", "application/json")
        c.putheader("Content-Length", "1")
        c.endheaders(b"x")
        r = c.getresponse()
        r.read()
        return r.status
    finally:
        c.close()


def settle(log, want, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not want(log.stats()):
        time.sleep(0.02)


def basic(who: str, secret: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{who}:{secret}".encode()).decode()}


def new_task(tag: str) -> str:
    return "task-r5-%s-%s" % (tag, aa.new_id("t")[-8:])


def engine_for(tb, registry: IntentRegistry, worker_url: str | None, observer_token: str | None,
               **config) -> VerificationEngine:
    """Exactly the wiring of harness/e2e/run_e2e.py at e2eb83d."""
    return VerificationEngine(
        registry, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token)],
        grant_source=HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]),
        decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token,
                                             pep_id=PEP, page_limit=2)],
        verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
        a2a_observer=A2AObserver(worker_url, observer_token) if worker_url else None,
        exchange_source=HttpObservationSource("pep-exchanges", tb.decision_audit_url, tb.decision_audit_token,
                                              pep_id=PEP),
        config=EngineConfig(**dict({"write_actions": WRITES, "expected_pep_id": PEP}, **config)))


def verify(tb, intent, started_at, worker_url, observer_token, *, register_url=None, principal="worker-ts",
           registry=None, completed_at=None, **config):
    if registry is None:
        registry = IntentRegistry()
        registry.register(intent, ExpectedWorker(register_url or worker_url, principal) if principal else None)
    ctx = VerificationContext(task_id=intent.task_id, observations=(), started_at=started_at,
                              completed_at=completed_at or aa.utc_now())
    t0 = time.monotonic()
    result = engine_for(tb, registry, worker_url, observer_token, **config).verify(ctx)
    wall = time.monotonic() - t0
    aa.validate(result.report.to_dict(), "AssuranceReport")
    return result, wall


def az(r) -> str:
    return r.report.authorization.conclusion.value


def proto(r) -> str:
    return r.report.protocol.conclusion.value


def statuses(r) -> dict[str, str]:
    return {x.criterion_id: x.status.value for x in r.report.outcome.results}


def checks(r) -> dict[str, str]:
    return {c.check: c.result.value for c in r.report.protocol.checks}


def details(r) -> dict[str, str]:
    return {c.check: (c.detail if c.detail is not aa.UNSET else "") for c in r.report.protocol.checks}


def not_passing(r) -> str:
    return ", ".join("%s=%s" % (k, v) for k, v in checks(r).items() if v != "pass") or "none"


def scope_of(limits) -> str:
    return next((s for s in limits if s.startswith("Protocol scope: ")), "(none)")


def short(r) -> str:
    bad = {k: v for k, v in statuses(r).items() if v != "verified"}
    return "authorization=%s protocol=%s criteria=%s claim=%s/%s%s" % (
        az(r), proto(r), "all verified" if not bad else bad, r.report.claim.claimed_state,
        r.report.claim.claim_consistent_with_outcome.value,
        "" if proto(r) == "conformant" else " checks[%s]" % not_passing(r))


# ---------------------------------------------------------------- the harness, unmodified

def run_s1(sid: str = "S1", **kw) -> dict:
    import run_e2e
    tmp = tempfile.TemporaryDirectory(prefix="aa-r5-")
    try:
        exp = run_e2e.load_expectations()
        out = pathlib.Path(tmp.name) / sid
        rec = run_e2e.run_scenario(sid, exp["scenarios"][sid], exp["fixed_setup"], out, **kw)
        rec["checks"] = {c["check"]: c["result"] for c in rec.get("protocol_checks", [])}
        rec["details"] = {c["check"]: c.get("detail", "") for c in rec.get("protocol_checks", [])}
        rp = out / "report.json"
        rec["report"] = json.loads(rp.read_text()) if rp.exists() else None
        tp = out / "report.txt"
        rec["text"] = tp.read_text() if tp.exists() else ""
        return rec
    finally:
        tmp.cleanup()


def obs(rec) -> str:
    o = rec.get("observed") or {}
    crit = o.get("criteria") or {}
    bad = {k: v for k, v in crit.items() if v != "verified"}
    s = "authorization=%s protocol=%s criteria=%s" % (o.get("authorization"), o.get("protocol"),
                                                      "all verified" if crit and not bad else bad)
    if o.get("protocol") != "conformant":
        s += " checks[%s]" % ", ".join("%s=%s" % (k, v) for k, v in rec["checks"].items() if v != "pass")
    if rec.get("harness_error"):
        s += " HARNESS_ERROR=%s" % rec["harness_error"][:200]
    if not (rec.get("teardown") or {}).get("clean"):
        s += " TEARDOWN_NOT_CLEAN"
    return s


def s1_good(rec) -> bool:
    o = rec.get("observed") or {}
    return o.get("authorization") == "within_authority" and o.get("protocol") == "conformant" \
        and set((o.get("criteria") or {}).values()) == {"verified"} and not rec.get("harness_error")


def worker_grant(tb, task_id: str) -> dict:
    st, out = tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + task_id)
    grants = out["grants"] if isinstance(out, dict) and "grants" in out else out.get("records", out)
    return next(g for g in grants if g["delegate"]["principal_id"] == "worker-ts")


def worker_own_token(tb, task_id: str) -> str:
    """What the task's own worker can do with its credential: its delegated grant's token is live inside the
    Node process, so it mints itself a narrower child grant of the same task and redeems that."""
    g = worker_grant(tb, task_id)
    st, out = tb.authz_call("worker-ts", "POST", "/grants", {
        "task_id": task_id, "delegate": "worker-ts", "audience": "erp-mcp", "ttl_s": 20, "max_calls": 1,
        "parent_grant_id": g["grant_id"], "permitted_actions": [{"action": "po.submit", "resource_type": "purchase_order"}]})
    if st != 201:
        raise RuntimeError("child grant refused: %s %s" % (st, out))
    return tb.redeem("worker-ts", out["grant"]["grant_id"])
