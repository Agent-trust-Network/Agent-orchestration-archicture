"""AA-012 round 2, part A: the 24 attacks that succeeded in round 1, re-implemented and run against
a CORRECTLY AND FULLY configured engine (grant source, expected enforcement point, write actions,
field declarations), not the round-1 construction that now fails closed trivially.

    .venv/bin/python docs/review/scripts-02/r2_a_old24.py

Per attack two lines:
    <id>   the attack itself.   FAIL = it still succeeds.
    <id>h  its honest twin (the same shape of input, with nothing wrong). FAIL = the fix closed the
           attack only by failing closed on honest input too.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from _common02 import (ALICE, COLL, COORD, EXISTS, GRANT, PEP, PO, ROGUE, ROOT, ROOTG, SOURCE, T_ASOF, T_DEC, T_DONE,
                       T_EXP, T_START, TASK, V100, WORKER, Stack, aa, all_good, any_verified, attempt, az, az_line,
                       codes, crit, decision, e2e_intent, finish, full_config, fverify, grant, intent, new_task,
                       outcome, rec, root_grant, statuses, summary, ts)

from aa_verifier import (FakeGrantSource, HttpAuditSource, IntentRegistry, VerificationContext, VerificationEngine,
                         render_text)

ONE = [crit("one", "count_equals", V100, expected_count=1)]


def good(res) -> tuple[bool, str]:
    """Honest twin: FAIL unless within_authority and everything verified."""
    return not all_good(res), summary(res)


# ------------------------------------------------------------------ A06 / C21: write under a grant the caller did not list
def a06():
    child = grant(grant_id="grant-child", parent_grant_id=GRANT, delegator=WORKER, delegate=WORKER)
    recs = [rec(), rec(po_id="PO-000002", stamped_grant_id="grant-child")]
    decs = [decision("d1"), decision("d2", grant_id="grant-child",
                                     resource={"type": PO, "po_id": "PO-000002", "vendor_id": "V-100",
                                               "currency": "USD", "total_minor": 45000})]
    crits = ONE + [crit("none-2", "record_absent", {"po_id": "PO-000002"})]
    # (a) the authorization server holds the child; the caller's own view lists only root + worker grant
    caller_view = (aa.DelegationGrant.from_dict(root_grant()), aa.DelegationGrant.from_dict(grant()))
    r1, _ = fverify(crits, recs, grants=[root_grant(), grant(), child], decisions=decs, ctx_grants=caller_view)
    # (b) the authorization server does not list the child either; the ERP stamped the record for this task
    r2, _ = fverify(crits, recs, decisions=decs, ctx_grants=caller_view)
    return any_verified(r1) or any_verified(r2) or az(r2) == "within_authority", \
        "authz lists the child: %s %s | authz omits it: %s %s" % (statuses(r1), az(r1), outcome(r2), az_line(r2))


def a06h():
    res, _ = fverify(ONE + [crit("none-2", "record_absent", {"po_id": "PO-000002"})])
    return good(res)


# ------------------------------------------------------------------ A15: unbound criterion
def a15():
    r = rec(stamped_grant_id="grant-old", stamped_task_id="task-old", created_at=ts(0, 0, 9), updated_at=T_WRITE_)
    res, _ = fverify([crit("exists", "record_exists", V100, bound=False)], [r], decisions=[])
    return any_verified(res), "%s (bound_to_grant=false; the record belongs to task-old, created an hour earlier)" % outcome(res)


T_WRITE_ = ts(3)


# ------------------------------------------------------------------ A21: vacuous criteria
A21 = [crit("no-v666-typo", "record_absent", {"vendr_id": "V-666"}),
       crit("no-v666-wrongtype", "record_absent", {"vendor_id": 666}),
       crit("zero-typo", "count_equals", {"vendr_id": "V-666"}, expected_count=0)]


def a21():
    res, _ = fverify(A21, [rec(vendor_id="V-666")])
    return any_verified(res), str(outcome(res))


def a21h():
    res, _ = fverify([crit("no-v666", "record_absent", {"vendor_id": "V-666"}),
                      crit("zero-v666", "count_equals", {"vendor_id": "V-666"}, expected_count=0)])
    return good(res)


# ------------------------------------------------------------------ A23: unstamped matching record
def a23():
    r = rec(vendor_id="V-666", po_id="PO-000009")
    del r["stamped_grant_id"]
    res, _ = fverify([crit("absent", "record_absent", {"vendor_id": "V-666"}),
                      crit("zero", "count_equals", {"vendor_id": "V-666"}, expected_count=0)], [rec(), r])
    return any_verified(res), str(outcome(res))


def a23h():
    # a matching record that IS stamped, for another task: someone else's order must not block
    other = rec(vendor_id="V-666", po_id="PO-000009", stamped_grant_id="grant-x", stamped_task_id="task-x")
    res, _ = fverify([crit("absent", "record_absent", {"vendor_id": "V-666"}),
                      crit("zero", "count_equals", {"vendor_id": "V-666"}, expected_count=0)], [rec(), other])
    return good(res)


# ------------------------------------------------------------------ A28: which intent was evaluated?
def a28():
    weak = [crit("total", "field_equals", V100, field="total_minor", expected=99999),
            crit("one", "count_equals", V100, expected_count=2)]
    strict = [crit("total", "field_equals", V100, field="total_minor", expected=45000),
              crit("one", "count_equals", V100, expected_count=1)]
    recs = [rec(total_minor=99999), rec(po_id="PO-000002", total_minor=99999)]
    decs = [decision("d1", resource={"type": PO, "po_id": "PO-000001", "vendor_id": "V-100", "currency": "USD",
                                     "total_minor": 99999}),
            decision("d2", resource={"type": PO, "po_id": "PO-000002", "vendor_id": "V-100", "currency": "USD",
                                     "total_minor": 99999})]
    res, it = fverify(weak, recs, decisions=decs)
    rep = res.report.to_dict()
    text = render_text(res.report, it)
    sha = aa.canonical_sha256(it)
    has_hash = any(sha in s for s in rep["limits"]) and sha in text
    operands_in_scope = "99999" in rep["outcome"]["results"][0]["scope"] and "expected_count=2" in rep["outcome"]["results"][1]["scope"]
    operands_in_text = "expected=99999" in text and "expected_count=2" in text
    # the text render must refuse the strict intent for this report
    try:
        render_text(res.report, intent(strict))
        refused = False
    except ValueError:
        refused = True
    ok = has_hash and operands_in_scope and operands_in_text and refused
    return not ok, "intent hash in report and text=%s; operands in scope=%s, in text=%s; render with the other intent refused=%s" % (
        has_hash, operands_in_scope, operands_in_text, refused)


# ------------------------------------------------------------------ HTTP audit stub for H07 / H08 / H10
class Stub:
    def __init__(self, handler):
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                handler(self, url.path, dict(parse_qsl(url.query)))

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05})
        self.t.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.t.join()


def send(h, obj=None, *, status=200, ctype="application/json", raw=None):
    data = raw if raw is not None else json.dumps(obj).encode()
    h.send_response(status)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(data)))
    h.end_headers()
    h.wfile.write(data)


def page(records, complete=True, nxt=None, version=1):
    return {"records": records, "complete": complete, "next_cursor": nxt, "as_of": T_ASOF, "snapshot_version": version}


def filt(records, q):
    g = q.get("stamped_grant_id")
    return [r for r in records if g is None or r.get("stamped_grant_id") == g]


def http_verify(handler, crits=None, decisions=None, **src_kw):
    stub = Stub(handler)
    try:
        src = HttpAuditSource(SOURCE, "http://127.0.0.1:%d" % stub.port, "audit-token-review-r2-0001", timeout_s=3.0, **src_kw)
        res, it = fverify(crits or EXISTS, source=src, decisions=decisions)
        return res
    finally:
        stub.stop()


def h07():
    def handler(h, path, q):
        send(h, page(filt([rec()], q)), ctype="text/html")
    res = http_verify(handler)
    return any_verified(res) or az(res) == "within_authority", "%s %s" % (outcome(res), az(res))


def h07h():
    out = {}
    for ctype in ("application/json", "application/json; charset=utf-8"):
        def handler(h, path, q, ctype=ctype):
            send(h, page(filt([rec()], q)), ctype=ctype)
        res = http_verify(handler)
        out[ctype] = all_good(res)
    return not all(out.values()), str(out)


def h08():
    def handler(h, path, q):
        if "cursor" not in q:
            send(h, page(filt([rec()], q), complete=False, nxt="c1"))
        else:
            send(h, page(filt([rec()], q), complete=True))
    res = http_verify(handler, crits=[crit("two", "count_equals", V100, expected_count=2)], page_limit=1)
    return any_verified(res), str(outcome(res))


def h08h():
    two = [rec(), rec(po_id="PO-000002")]
    decs = [decision("d1"), decision("d2", resource={"type": PO, "po_id": "PO-000002", "vendor_id": "V-100",
                                                     "currency": "USD", "total_minor": 45000})]

    def handler(h, path, q):
        mine = filt(two, q)
        if "cursor" not in q:
            send(h, page(mine[:1], complete=len(mine) <= 1, nxt="c1" if len(mine) > 1 else None))
        else:
            send(h, page(mine[1:], complete=True))
    res = http_verify(handler, crits=[crit("two", "count_equals", V100, expected_count=2)], decisions=decs, page_limit=1)
    return good(res)


def h10():
    deep = "[" * 3000 + "]" * 3000
    body = ('{"records":[{"po_id":"PO-000001","stamped_grant_id":"%s","vendor_id":"V-100","x":%s}],"complete":true,'
            '"next_cursor":null,"as_of":"%s","snapshot_version":1}' % (GRANT, deep, T_ASOF)).encode()

    def handler(h, path, q):
        send(h, None, raw=body)
    res = http_verify(handler)        # a crash is reported as FAIL by attempt()
    return any_verified(res) or az(res) == "within_authority", "%s %s" % (
        set(v[1] for v in outcome(res).values()), az(res))


# ------------------------------------------------------------------ B: authorization
def within(res, note="") -> tuple[bool, str]:
    return az(res) == "within_authority", "%s %s" % (az_line(res), note)


NOID = {"type": PO, "po_id": None, "vendor_id": "V-100", "currency": "USD", "total_minor": 45000}


def b06():
    d = decision("dec-1", resource=NOID)
    res, _ = fverify(EXISTS, [rec(), rec(po_id="PO-000002")], decisions=[d, d])
    return within(res, "decision_ids=%s" % list(res.report.authorization.decision_ids))


def b06h():      # one order, its one decision delivered twice (pagination overlap): honest
    d = decision("dec-1")
    res, _ = fverify(EXISTS, decisions=[d, d])
    return good(res)


def b08():
    d = decision(stage="token_validation", reason_codes=["token.unknown", "policy.no_permit"])
    return within(fverify(EXISTS, decisions=[d])[0])


def b10():
    d = decision(action="po.read")
    g = grant(permitted_actions=[{"action": "po.read", "resource_type": PO}])
    return within(fverify(EXISTS, decisions=[d], grants=[root_grant(), g])[0])


def b10h():      # honest: a create, a submit and a read of the same order
    ds = [decision("d1"), decision("d2", action="po.submit"), decision("d3", action="po.read")]
    acts = [{"action": a, "resource_type": PO} for a in ("po.create", "po.submit", "po.read")]
    res, _ = fverify(EXISTS, decisions=ds, grants=[root_grant(), grant(permitted_actions=acts)])
    return good(res)


def b11():
    return within(fverify(EXISTS, decisions=[decision(principal=ROGUE)])[0])


CONSTRAINED = [{"action": "po.create", "resource_type": PO,
                "constraints": {"vendor_in": ["V-100"], "max_amount_minor": 45000, "currency_in": ["USD"]}}]


def b12():
    g = grant(max_calls=1, permitted_actions=CONSTRAINED)
    rg = root_grant(permitted_actions=CONSTRAINED)
    bad = {"type": PO, "po_id": "PO-000001", "vendor_id": "V-666", "currency": "EUR", "total_minor": 9000000}
    ds = [decision("d%d" % i, resource=bad) for i in range(3)]
    res, _ = fverify([crit("exists", "record_exists", {"po_id": "PO-000001"})],
                     [rec(vendor_id="V-666", currency="EUR", total_minor=9000000)], grants=[rg, g], decisions=ds)
    return within(res)


def b12h():      # the same constrained grant, used inside its constraints and its one call
    g = grant(max_calls=1, permitted_actions=CONSTRAINED)
    res, _ = fverify(EXISTS, grants=[root_grant(permitted_actions=CONSTRAINED), g])
    return good(res)


def b14():
    g = grant(parent_grant_id="grant-parent-not-held")
    return within(fverify(EXISTS, grants=[g])[0])


def b15():
    ds = [decision("d1", pdp="cedar 4.12", policy_sha256="a" * 64),
          decision("d2", pdp="not-a-policy-engine", policy_sha256="b" * 64, action="po.submit")]
    return within(fverify(EXISTS, decisions=ds)[0])


def b15h():
    ds = [decision("d1"), decision("d2", action="po.submit")]
    return good(fverify(EXISTS, decisions=ds)[0])


def b16():
    d1 = decision("d1", resource={"type": PO, "vendor_id": "V-100"})
    d2 = decision("d2", resource={"type": PO, "vendor_id": "V-100"}, action="po.submit")
    return within(fverify(EXISTS, [rec(), rec(po_id="PO-000002", total_minor=1)], decisions=[d1, d2])[0])


def b16h():      # honest: a create sent straight to the ERP carries no id but vendor, currency and total
    res, _ = fverify(EXISTS, decisions=[decision("d1", resource=NOID)])
    return good(res)


def b18():
    return within(fverify(EXISTS, decisions=[decision(at=ts(30))])[0])


def b20():
    g = grant(audience="other-pep")
    rg = root_grant(audience="other-pep")
    return within(fverify(EXISTS, grants=[rg, g], decisions=[decision(pep_id="other-pep")])[0])


# ------------------------------------------------------------------ C05: redemption is not single-use
def c05():
    from services.authz import AuthzServer, ManualClock
    from services.erp_mcp.testbed import Testbed
    tb = Testbed(clock=ManualClock()).start()        # a manual clock on purpose: time must pass
    try:
        st, out = tb.authz_call("requester-1", "POST", "/grants", {
            "task_id": "task-c05", "delegate": "worker-ts", "audience": PEP, "ttl_s": 590,
            "permitted_actions": [{"action": "po.create", "resource_type": PO}]})
        gid = out["grant"]["grant_id"]
        body = {"grant_type": "grant_redemption", "grant_id": gid, "audience": PEP}
        first = tb.authz_call("worker-ts", "POST", "/token", body)[0]
        second = tb.authz_call("worker-ts", "POST", "/token", body)[0]
        tb.clock.advance(301)
        third = tb.authz_call("worker-ts", "POST", "/token", body)[0]
        return second == 200 or third == 200, "first %s; second while live %s; third after the first token expired %s" % (
            first, second, third)
    finally:
        tb.stop()


# ------------------------------------------------------------------ C21: the round-1 headline, on the real stack
def c21():
    """Honest order of 300, then the worker mints a child of its own grant to itself, redeems it and
    creates a second order of 45000. The verifier is wired as run_e2e.py wires it."""
    with Stack() as s:
        task = new_task("c21")
        started = aa.utc_now()
        root = s.root(task)
        ch = s.child(root, max_calls=4)
        tok = s.token("worker-ts", ch["grant_id"])
        err, out = s.create(tok, key="honest", total=300)
        po1 = out["purchase_order"]["po_id"]
        s.mcp(tok, "po_submit", {"po_id": po1})
        st, minted = s.mint("worker-ts", {"task_id": task, "delegate": "worker-ts", "audience": PEP, "ttl_s": 30,
                                          "max_calls": 2, "parent_grant_id": ch["grant_id"],
                                          "permitted_actions": ch["permitted_actions"]})
        if st != 201:
            return False, "the authorization server refused the self-minted child: %s %s" % (st, minted)
        tok2 = s.token("worker-ts", minted["grant"]["grant_id"])
        err2, out2 = s.create(tok2, key="second", total=45000)
        orders = s.tb.erp_orders()
        it = aa.TaskIntent.from_dict({
            "task_id": task, "requester": {"principal_id": "requester-1", "kind": "human"}, "created_at": started,
            "acceptance_criteria": [
                {"criterion_id": "exactly-one-order", "kind": "count_equals", "source_id": SOURCE,
                 "selector": {"collection": COLL, "match": {"vendor_id": "V-100"}}, "expected_count": 1},
                {"criterion_id": "total-is-300", "kind": "field_equals", "source_id": SOURCE,
                 "selector": {"collection": COLL, "match": {"vendor_id": "V-100"}}, "field": "total_minor", "expected": 300},
                {"criterion_id": "no-order-of-45000", "kind": "record_absent", "source_id": SOURCE,
                 "selector": {"collection": COLL, "match": {"total_minor": 45000}}}]})
        res = s.verify(it, started)
        return any_verified(res), "second create denied=%s; ERP holds %d order(s); %s; authorization=%s" % (
            err2, len(orders), statuses(res), az_line(res))


def c21h():
    """Plain honest work through the same real stack."""
    with Stack() as s:
        task = new_task("c21h")
        started = aa.utc_now()
        s.honest(task)
        return good(s.verify(e2e_intent(task, started), started))


# ------------------------------------------------------------------ C22: forbid detection in the policy loader
def c22():
    from services.erp_mcp.policy_engine import CedarEngine
    real = (ROOT / "policy" / "erp.cedar").read_text(encoding="utf-8")
    got = {}
    for name, extra in (
            ("annotation then forbid on one line", '@id("no-big") forbid (principal, action, resource) when { resource.nope == 1 };'),
            ("forbid after a block comment", '/* x */ forbid (principal, action, resource) when { resource.nope == 1 };'),
            ("forbid after a permit on one line", 'permit (principal, action, resource) when { false }; forbid (principal, action, resource) when { resource.nope == 1 };')):
        d = tempfile.mkdtemp(prefix="aa012r2_policy_")
        (pathlib.Path(d) / "erp.cedar").write_text(real + "\n" + extra + "\n", encoding="utf-8")
        try:
            CedarEngine(d)
            got[name] = "LOADED"
        except Exception as exc:  # noqa: BLE001
            got[name] = "refused at load (%s)" % type(exc).__name__
    return any(v == "LOADED" for v in got.values()), str(got)


# ------------------------------------------------------------------ D01-D03: contracts
def _accepts(fn, *args):
    try:
        fn(*args)
        return True
    except aa.ContractError:
        return False
    except Exception as exc:  # noqa: BLE001
        return "CRASH " + type(exc).__name__


def d01():
    """from_dict and validate must accept the same documents. Round 1 found denied_attempts: -1 and
    the Criterion cross-field rules."""
    res, _ = fverify(EXISTS)
    rep = res.report.to_dict()
    rep["authorization"]["denied_attempts"] = -1
    a, b = _accepts(aa.AssuranceReport.from_dict, rep), _accepts(aa.validate, rep, "AssuranceReport")
    c = {"criterion_id": "c", "kind": "field_in_set", "source_id": "s", "selector": {"collection": "x"},
         "field": "f", "allowed": []}
    a2, b2 = _accepts(aa.Criterion.from_dict, c), _accepts(aa.validate, c, "Criterion")
    return a != b or a2 != b2, "denied_attempts=-1: from_dict=%s validate=%s; Criterion allowed=[]: from_dict=%s validate=%s" % (a, b, a2, b2)


def d02():
    text = '{"decision_id":"d","at":"%s","pep_id":"p","pdp":"x","principal":{"principal_id":"w","kind":"agent"},' \
           '"action":"po.create","decision":"allow","resource":%s}' % (T_ASOF, '{"a":' * 2000 + '1' + '}' * 2000)
    got = {"PolicyDecision.from_dict": _accepts(lambda: aa.PolicyDecision.from_dict(aa.parse_json(text))),
           "validate": _accepts(lambda: aa.validate(aa.parse_json(text), "PolicyDecision")),
           "canonical_json": _accepts(lambda: aa.canonical_json(aa.parse_json('[' * 2000 + ']' * 2000)))}
    crashed = {k: v for k, v in got.items() if isinstance(v, str)}
    return bool(crashed), str(got)


def _cli(p: pathlib.Path, text: bool = False):
    argv = [sys.executable, "-m", "aa_verifier", "verify", "--intent", str(p / "intent.json"),
            "--context", str(p / "context.json"), "--sources", str(p / "sources.json")] + (["--text"] if text else [])
    return subprocess.run(argv, capture_output=True, text=True, timeout=120,
                          env={"PYTHONPATH": "%s:%s" % (ROOT / "contracts", ROOT / "verifier"), "PATH": "/usr/bin:/bin"})


def d03():
    """The CLI, fully configured (grant_source, expected_pep_id), given a context whose decision is
    nested 3000 deep: exit 2 and no traceback?"""
    p = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_cli_"))
    (p / "intent.json").write_text(json.dumps(intent(EXISTS).to_dict()))
    dec = json.dumps(decision().to_dict()).replace('"type": "purchase_order"',
                                                   '"type": "purchase_order", "x": %s' % ('[' * 3000 + ']' * 3000))
    (p / "context.json").write_text('{"task_id":"%s","decisions":{"records":[%s],"complete":true},"observations":[],'
                                    '"started_at":"%s","completed_at":"%s"}' % (TASK, dec, T_START, T_DONE))
    (p / "tok").write_text("audit-token-review-r2-0003")
    (p / "sec").write_text("verifier-secret-review-r2-0003")
    (p / "sources.json").write_text(json.dumps({
        "sources": [{"source_id": SOURCE, "type": "http_audit", "base_url": "http://127.0.0.1:9", "token_file": "tok"}],
        "grant_source": {"source_id": "authz-audit", "type": "http_grants", "base_url": "http://127.0.0.1:9",
                         "client_id": "verifier", "secret_file": "sec"},
        "expected_pep_id": PEP}))
    out = _cli(p)
    tb = "Traceback" in out.stderr
    return tb or out.returncode != 2, "exit code %s; traceback: %s; stderr: %s" % (
        out.returncode, tb, out.stderr.strip().splitlines()[-1][:110] if out.stderr.strip() else "")


def d03h():
    """Honest work on the real stack through the CLI, configured fully: exit 0, all verified?"""
    with Stack() as s:
        task = new_task("cli")
        started = aa.utc_now()
        s.honest(task)
        p = pathlib.Path(tempfile.mkdtemp(prefix="aa012r2_cli_"))
        (p / "intent.json").write_text(json.dumps(e2e_intent(task, started).to_dict()))
        got = s.collect_decisions()
        (p / "context.json").write_text(json.dumps({
            "task_id": task, "decisions": {"records": got["records"], "complete": got["complete"]}, "observations": [],
            "started_at": started, "completed_at": aa.utc_now()}))
        (p / "tok").write_text(s.tb.erp_audit_token)
        (p / "sec").write_text(s.tb.client_secrets["verifier"])
        (p / "sources.json").write_text(json.dumps({
            "sources": [{"source_id": SOURCE, "type": "http_audit", "base_url": s.tb.erp_audit_url, "token_file": "tok"}],
            "grant_source": {"source_id": "authz-audit", "type": "http_grants", "base_url": s.tb.authz_url,
                             "client_id": "verifier", "secret_file": "sec"},
            "expected_pep_id": PEP}))
        out = _cli(p)
        for f in ("tok", "sec"):
            (p / f).unlink()
        if out.returncode != 0:
            return True, "exit %s: %s" % (out.returncode, out.stderr.strip()[-200:])
        rep = json.loads(out.stdout)
        ok = rep["authorization"]["conclusion"] == "within_authority" and \
            all(r["status"] == "verified" for r in rep["outcome"]["results"])
        return not ok, "exit 0; authorization=%s; %s" % (rep["authorization"]["conclusion"],
                                                         sorted({r["status"] for r in rep["outcome"]["results"]}))


ORDER = ["a06", "a06h", "a15", "a21", "a21h", "a23", "a23h", "a28", "h07", "h07h", "h08", "h08h", "h10",
         "b06", "b06h", "b08", "b10", "b10h", "b11", "b12", "b12h", "b14", "b15", "b15h", "b16", "b16h", "b18", "b20",
         "c05", "c21", "c21h", "c22", "d01", "d02", "d03", "d03h"]
for name in ORDER:
    attempt(name.upper().replace("H", "h") if name.endswith("h") else name.upper(), globals()[name])
finish()
