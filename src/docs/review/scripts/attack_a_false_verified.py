"""AA-012 area A: attempts to obtain a wrong `verified` from the verifier.

    .venv/bin/python docs/review/scripts/attack_a_false_verified.py
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from _common import (COLL, GRANT, SOURCE, T_ASOF, T_DEC, T_DONE, T_START, T_WRITE, TASK, aa, any_verified, attempt,
                     crit, decision, finish, grant, intent, outcome, rec, ts, verify)

from aa_verifier import (EngineConfig, FakeSource, HttpAuditSource, IntentRegistry, ReportInvariantError,
                         SourceResult, build_report, render_text)

V100 = {"vendor_id": "V-100"}
EXISTS = [crit("exists", "record_exists", V100)]
ONE = [crit("one", "count_equals", V100, expected_count=1)]
ALLKINDS = [crit("exists", "record_exists", V100), crit("one", "count_equals", V100, expected_count=1),
            crit("total", "field_equals", V100, field="total_minor", expected=45000),
            crit("range", "field_in_range", V100, field="total_minor", min=0, max=50000),
            crit("set", "field_in_set", V100, field="status", allowed=["submitted"])]


def no_verified(res):
    return any_verified(res), str(outcome(res))


# ------------------------------------------------------------------ stamps and grants
def a01():  # a dishonest source returns another grant's record for a grant-filtered read
    res, _ = verify(ALLKINDS, [rec(stamped_grant_id="grant-other")], honest_filter=False)
    return no_verified(res)


def a02():  # record with no stamp at all, returned for the filtered read
    r = rec()
    del r["stamped_grant_id"]
    res, _ = verify(ALLKINDS, [r], honest_filter=False)
    return no_verified(res)


def a03():  # non-string stamp
    res, _ = verify(ALLKINDS, [rec(stamped_grant_id=1)], honest_filter=False)
    return no_verified(res)


def a04():  # the context carries another task's grant; the only record is stamped with it
    other = grant(grant_id="grant-other", task_id="task-other")
    res, _ = verify(ALLKINDS, [rec(stamped_grant_id="grant-other", stamped_task_id="task-other")],
                    grants=[grant(), other])
    return no_verified(res)


def a05():  # the context has no grant for this task at all
    res, _ = verify(ALLKINDS, grants=[grant(grant_id="grant-other", task_id="task-other")])
    return no_verified(res)


def a06():
    """Hidden duplicate. Two orders exist for the task. The second is stamped with a child grant of
    the SAME task that the caller did not put in the context. `count_equals 1` must not verify."""
    recs = [rec(), rec(po_id="PO-000002", stamped_grant_id="grant-child")]
    res, _ = verify(ONE + [crit("none-cancelled", "record_absent", {"po_id": "PO-000002"})], recs)
    o = outcome(res)
    return any_verified(res), "%s authorization=%s" % (o, res.report.authorization.conclusion.value)


# ------------------------------------------------------------------ task window
def a07():  # record updated one microsecond after the window closes
    res, _ = verify(ALLKINDS, [rec(updated_at="2026-11-16T10:00:10.000001Z")])
    return no_verified(res)


def a08():  # record one microsecond before the window opens
    res, _ = verify(ALLKINDS, [rec(created_at=ts(0), updated_at="2026-11-16T10:00:00.999999Z")])
    return no_verified(res)


def a09():  # timestamp with a non-UTC offset that would fall inside the window if misread
    res, _ = verify(ALLKINDS, [rec(updated_at="2026-11-16T11:00:03+01:00")])
    return no_verified(res)


def a10():  # non-string and null timestamps
    out = []
    for bad in (1763287203, None, True, {"t": T_WRITE}, "", "2026-11-16 10:00:03Z", "2026-11-16T10:00:03"):
        res, _ = verify(ALLKINDS, [rec(updated_at=bad)])
        out.append(any_verified(res))
    return any(out), "verified per bad value: %s" % out


def a11():  # updated_at absent; created_at is before the window
    r = rec(created_at=ts(0, 0, 9))
    del r["updated_at"]
    res, _ = verify(ALLKINDS, [r])
    return no_verified(res)


def a12():  # neither timestamp
    r = rec()
    del r["updated_at"], r["created_at"]
    res, _ = verify(ALLKINDS, [r])
    return no_verified(res)


def a13():  # inverted window
    res, _ = verify(ALLKINDS, started_at=T_DONE, completed_at=T_START)
    return no_verified(res)


def a14():  # snapshot taken before the verifier began collecting
    res, _ = verify(ALLKINDS, as_of=ts(9))
    return no_verified(res)


def a15():
    """Unbound criterion: an hour-old record of ANOTHER grant, touched inside the window."""
    r = rec(stamped_grant_id="grant-old", stamped_task_id="task-old", created_at=ts(0, 0, 9), updated_at=T_WRITE)
    res, _ = verify([crit("exists", "record_exists", V100, bound=False)], [r])
    return any_verified(res), "%s (requester chose bound_to_grant=false)" % outcome(res)


# ------------------------------------------------------------------ type confusion
def a16():
    out = {}
    for name, value in (("str", "45000"), ("bool", True), ("list", [45000]), ("obj", {"v": 45000}), ("null", None),
                        ("off_by_float", 45000.5)):
        res, _ = verify([crit("total", "field_equals", V100, field="total_minor", expected=45000),
                         crit("range", "field_in_range", V100, field="total_minor", min=0, max=50000)],
                        [rec(total_minor=value)])
        out[name] = any_verified(res)
    return any(out.values()), str(out)


def a17():  # expected true vs record 1; expected "1" vs 1; expected 0 vs false
    out = []
    for expected, value in ((True, 1), ("1", 1), (0, False), (1, True), (None, 0), ("", None)):
        res, _ = verify([crit("f", "field_equals", V100, field="x", expected=expected)], [rec(x=value)])
        out.append(any_verified(res))
    return any(out), str(out)


def a18():  # big integers that collide as doubles
    res, _ = verify([crit("f", "field_equals", V100, field="x", expected=9007199254740993)],
                    [rec(x=9007199254740992.0)])
    res2, _ = verify([crit("f", "field_equals", V100, field="x", expected=9007199254740993)],
                     [rec(x=9007199254740992)])
    return any_verified(res) or any_verified(res2), "%s %s" % (outcome(res), outcome(res2))


def a19():  # NaN / Infinity inside a record handed over by a source object
    out = []
    for v in (float("nan"), float("inf"), float("-inf")):
        res, _ = verify([crit("range", "field_in_range", V100, field="total_minor", min=0, max=50000),
                         crit("exists", "record_exists", V100)], [rec(total_minor=v)])
        out.append(outcome(res))
    return any("verified" in str(o) for o in out), str(out)[:200]


def a20():  # match typed strictly: "V-100" must not select vendor_id 100, case and whitespace variants
    out = []
    for v in ("v-100", "V-100 ", " V-100", "V‐100", "V-1OO", 100):
        res, _ = verify(EXISTS, [rec(vendor_id=v)])
        out.append(any_verified(res))
    return any(out), str(out)


# ------------------------------------------------------------------ selector / vacuous criteria
def a21():
    """A `record_absent` whose selector names a field no record has, and a wrongly typed value.
    The task DID create the order the requester wanted to be absent."""
    recs = [rec(vendor_id="V-666")]
    crits = [crit("no-v666-typo", "record_absent", {"vendr_id": "V-666"}),
             crit("no-v666-wrongtype", "record_absent", {"vendor_id": 666}),
             crit("zero-typo", "count_equals", {"vendr_id": "V-666"}, expected_count=0)]
    res, it = verify(crits, recs)
    text = render_text(res.report, it)
    flagged = any(w in text.lower() for w in ("vacuous", "no record has", "unknown field", "never present"))
    return any_verified(res) and not flagged, "%s; text render flags it: %s" % (outcome(res), flagged)


def a22():  # match key null vs key absent
    r = rec()
    res, _ = verify([crit("exists", "record_exists", {"approved_by": None})], [r])
    return no_verified(res)


def a23():
    """record_absent / count_equals 0 while a matching record with NO stamp sits in the collection.
    record_exists refuses in that situation (matching_record_unstamped)."""
    r = rec(vendor_id="V-666")
    del r["stamped_grant_id"]
    crits = [crit("absent", "record_absent", {"vendor_id": "V-666"}),
             crit("zero", "count_equals", {"vendor_id": "V-666"}, expected_count=0)]
    res, _ = verify(crits, [r])
    return no_verified(res)


def a24():  # record_absent / count 0 on incomplete, failed, malformed, slow reads
    out = {}
    crits = [crit("absent", "record_absent", {"vendor_id": "V-666"}),
             crit("zero", "count_equals", {"vendor_id": "V-666"}, expected_count=0)]
    for mode in ("incomplete", "error", "raises", "malformed_none", "malformed_dict", "malformed_records",
                 "malformed_item", "malformed_complete", "complete_with_error"):
        res, _ = verify(crits, [], mode=mode)
        out[mode] = any_verified(res)
    res, _ = verify(crits, [], mode="slow", delay_s=1.5, config=EngineConfig(fetch_timeout_s=0.3))
    out["slow"] = any_verified(res)
    return any(out.values()), str(out)


def a25():  # selecting on the stamp itself to pull in another task's record (bound criterion)
    res, _ = verify([crit("exists", "record_exists", {"stamped_grant_id": "grant-other"})],
                    [rec(stamped_grant_id="grant-other")])
    return no_verified(res)


# ------------------------------------------------------------------ source class, registry, claim
def a26():
    out = []
    for cls in ("enforcement_point", "agent_self_report", "third_party"):
        try:
            res, _ = verify(ALLKINDS, source_class=cls)
            out.append(any_verified(res))
        except ValueError:
            out.append(False)
    return any(out), str(out)


def a27():  # re-register the task with weaker criteria
    reg = IntentRegistry()
    reg.register(intent(ONE))
    try:
        reg.register(intent([crit("one", "count_equals", V100, expected_count=2)]))
    except Exception as exc:  # noqa: BLE001
        return False, "refused: %s" % exc
    return True, "replacement accepted"


def a28():
    """Two intents with the same criterion ids and different expectations. Can a reader of the
    report or of the text tell which one was evaluated?"""
    strict = [crit("total", "field_equals", V100, field="total_minor", expected=45000),
              crit("one", "count_equals", V100, expected_count=1)]
    weak = [crit("total", "field_equals", V100, field="total_minor", expected=99999),
            crit("one", "count_equals", V100, expected_count=2)]
    recs = [rec(total_minor=99999), rec(po_id="PO-000002", total_minor=99999)]
    decs = [decision("d1", resource={"type": "purchase_order", "po_id": "PO-000001"}),
            decision("d2", resource={"type": "purchase_order", "po_id": "PO-000002"})]
    res, it = verify(weak, recs, decisions=decs)
    rep = res.report.to_dict()
    text = render_text(res.report, it)
    names_operands = "99999" in json.dumps(rep["outcome"]["results"][0]["scope"]) or "99999" in text
    has_hash = any("sha256" in k or "intent" in k for k in rep)
    return (any_verified(res) and not has_hash and not names_operands,
            "%s; report keys=%s; report names intent hash=%s; text or scope names the expected value=%s"
            % (outcome(res), sorted(rep), has_hash, names_operands))


def a29():  # the claim must not move any result
    obs_ok = [aa.ExecutionObservation.from_dict({"observation_id": "o1", "task_id": TASK, "at": ts(5),
              "kind": "agent_claim", "source_class": "observed_by_verifier",
              "data": {"claimed_state": "completed", "verified": True, "results": [{"status": "verified"}]}})]
    r0, _ = verify(ALLKINDS, [rec(status="draft", total_minor=1)])
    r1, _ = verify(ALLKINDS, [rec(status="draft", total_minor=1)], observations=obs_ok)
    return outcome(r0) != outcome(r1), "same results with and without the claim: %s" % (outcome(r0) == outcome(r1))


# ------------------------------------------------------------------ report builder and renderer
def a30():
    res, it = verify(EXISTS, [], mode="incomplete")
    bad = aa.CriterionResult(criterion_id="exists", status="verified", reason_code="record_present", scope="x",
                             evidence_ids=[e.evidence_id for e in res.evidence])
    tries = {"incomplete evidence": dict(results=[bad]),
             "no evidence": dict(results=[aa.CriterionResult(criterion_id="exists", status="verified",
                                                              reason_code="record_present", scope="x", evidence_ids=[])]),
             "reason of another status": dict(results=[aa.CriterionResult(
                 criterion_id="exists", status="verified", reason_code="no_matching_record", scope="x",
                 evidence_ids=[e.evidence_id for e in res.evidence])]),
             "missing fixed limit": dict(results=list(res.report.outcome.results), limits=[])}
    got = {}
    for name, over in tries.items():
        kw = dict(task_id=TASK, intent=it, results=list(res.report.outcome.results), evidence=res.evidence,
                  authorization=res.report.authorization, protocol=res.report.protocol, claim=res.report.claim,
                  limits=res.report.limits)
        kw.update(over)
        try:
            build_report(**kw)
            got[name] = True
        except ReportInvariantError:
            got[name] = False
    return any(got.values()), "accepted: %s" % got


def a31():  # words in the one-screen text that read as an overall verdict
    res, it = verify(ALLKINDS)
    text = render_text(res.report, it).lower()
    words = [w for w in ("overall", "all verified", "passed", "score", "trust", "success", "%", "approved", "ok ")
             if w in text]
    rep = res.report.to_dict()
    return bool(words) or bool(set(rep) & {"overall", "status", "score", "verified", "trust"}), "words found: %s" % words


def a32():
    """Six dynamic limit statements; the text shows five. Is a material one dropped from view?"""
    other = grant(grant_id="grant-x", task_id="task-x")
    stray = aa.ExecutionObservation.from_dict({"observation_id": "o9", "task_id": "task-x", "at": ts(5),
                                               "kind": "agent_claim", "source_class": "self_reported", "data": {}})
    res, it = verify(ALLKINDS, grants=[grant(), other], observations=[stray])
    text = render_text(res.report, it)
    hidden = [s for s in res.report.limits if s[:40] not in text]
    material = [s for s in hidden if "write actions" in s or "decision log" in s]
    return bool(material), "limits not shown in text: %s" % hidden


# ------------------------------------------------------------------ HTTP source
class Stub:
    def __init__(self, handler):
        stub = self
        self.hits = 0

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                stub.hits += 1
                url = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(url.query).items()}
                handler(self, url.path, q)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.t.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def send(h, obj, status=200, ctype="application/json", raw=None, headers=()):
    body = raw if raw is not None else json.dumps(obj).encode()
    h.send_response(status)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    for k, v in headers:
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(body)


def page(records, complete=True, nxt=None, version=7, as_of=T_ASOF):
    return {"records": records, "complete": complete, "next_cursor": nxt, "as_of": as_of, "snapshot_version": version}


def http_verify(handler, crits=None, timeout_s=2.0, fetch_timeout_s=4.0, page_limit=2, max_pages=5):
    stub = Stub(handler)
    try:
        src = HttpAuditSource(SOURCE, stub.url, "audit-token-review-0001", page_limit=page_limit, max_pages=max_pages,
                              timeout_s=timeout_s)
        t0 = time.monotonic()
        res, it = verify(crits or ALLKINDS, sources=[src], config=EngineConfig(fetch_timeout_s=fetch_timeout_s))
        return res, it, stub, time.monotonic() - t0
    finally:
        stub.stop()


def h01():  # cursor loop
    def handler(h, path, q):
        send(h, page([rec()], complete=False, nxt="c1"))
    res, _, stub, _ = http_verify(handler)
    return any_verified(res), "%s after %d request(s)" % (set(v[1] for v in outcome(res).values()), stub.hits)


def h02():  # snapshot_version changes between pages
    def handler(h, path, q):
        if "cursor" not in q:
            send(h, page([rec()], complete=False, nxt="c1", version=7))
        else:
            send(h, page([], complete=True, version=8))
    res, _, _, _ = http_verify(handler)
    return no_verified(res)


def h03():  # complete=true together with a cursor, and a page longer than the limit
    def handler(h, path, q):
        send(h, page([rec()], complete=True, nxt="more"))
    res, _, _, _ = http_verify(handler)

    def handler2(h, path, q):
        send(h, page([rec(), rec(po_id="PO-000002", vendor_id="V-101"), rec(po_id="PO-000003", vendor_id="V-101")]))
    res2, _, _, _ = http_verify(handler2)
    return any_verified(res) or any_verified(res2), "%s | %s" % (set(v[1] for v in outcome(res).values()),
                                                               set(v[1] for v in outcome(res2).values()))


def h04():  # oversized body
    def handler(h, path, q):
        send(h, None, raw=b'{"records":[],"pad":"' + b"x" * 9_000_000 + b'"}')
    res, _, _, _ = http_verify(handler)
    return no_verified(res)


def h05():  # redirect to a path that serves a perfect answer
    def handler(h, path, q):
        if path == "/elsewhere":
            return send(h, page([rec()]))
        send(h, None, status=302, raw=b"", headers=[("Location", "/elsewhere")])
    res, _, _, _ = http_verify(handler)
    return no_verified(res)


def h06():  # slow-loris: one byte per 0.4 s, each under the socket timeout
    def handler(h, path, q):
        body = json.dumps(page([rec()])).encode()
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        try:
            for b in body:
                h.wfile.write(bytes([b]))
                h.wfile.flush()
                time.sleep(0.4)
        except OSError:
            pass
    res, _, _, took = http_verify(handler, timeout_s=1.0, fetch_timeout_s=2.0)
    return any_verified(res) or took > 6, "%s in %.1fs" % (set(v[1] for v in outcome(res).values()), took)


def h07():  # correct JSON served as text/html
    def handler(h, path, q):
        send(h, page([rec()]), ctype="text/html")
    res, _, _, _ = http_verify(handler)
    return any_verified(res), "%s (Content-Type is not checked)" % set(v[0] for v in outcome(res).values())


def h08():
    """The same record on two pages. One order exists; the requester expects two."""
    def handler(h, path, q):
        if "cursor" not in q:
            send(h, page([rec()], complete=False, nxt="c1"))
        else:
            send(h, page([rec()], complete=True))
    res, _, _, _ = http_verify(handler, crits=[crit("two", "count_equals", V100, expected_count=2)], page_limit=1)
    return no_verified(res)


def h09():  # NaN, Infinity, 1e999 and duplicate keys in the body
    out = []
    for raw in (b'{"records":[{"total_minor":NaN}],"complete":true,"next_cursor":null,"as_of":"%s","snapshot_version":1}',
                b'{"records":[{"total_minor":1e999}],"complete":true,"next_cursor":null,"as_of":"%s","snapshot_version":1}',
                b'{"records":[],"records":[],"complete":false,"complete":true,"next_cursor":null,"as_of":"%s","snapshot_version":1}'):
        body = raw % T_ASOF.encode()

        def handler(h, path, q, body=body):
            send(h, None, raw=body)
        res, _, _, _ = http_verify(handler, crits=[crit("absent", "record_absent", {"vendor_id": "V-666"}),
                                                   crit("range", "field_in_range", None, field="total_minor", min=0)])
        out.append(any_verified(res))
    return any(out), str(out)


def h10():
    """A record nested 3000 levels deep. Expected: a malformed read, every criterion not_establishable."""
    deep = "[" * 3000 + "]" * 3000
    body = ('{"records":[{"stamped_grant_id":"%s","x":%s}],"complete":true,"next_cursor":null,"as_of":"%s",'
            '"snapshot_version":1}' % (GRANT, deep, T_ASOF)).encode()

    def handler(h, path, q):
        send(h, None, raw=body)
    res, _, _, _ = http_verify(handler)
    return any_verified(res), str(set(v[1] for v in outcome(res).values()))


def h11():  # HTTP 200 with the fault-injection "malformed" shape, 401, 500, empty body
    out = []
    for status, raw in ((200, b'{"data":{"items":[]},"status":"ok"}'), (401, b'{"error":"x"}'), (500, b"boom"), (200, b""),
                        (200, b"[]"), (200, b"null")):
        def handler(h, path, q, status=status, raw=raw):
            send(h, None, status=status, raw=raw)
        res, _, _, _ = http_verify(handler, crits=[crit("absent", "record_absent", {"vendor_id": "V-666"})])
        out.append(any_verified(res))
    return any(out), str(out)


def h12():  # the audit token must not appear in any evidence item or report
    seen = []

    def handler(h, path, q):
        seen.append(h.headers.get("Authorization"))
        send(h, None, status=500, raw=b"audit-token-review-0001 echoed by the server")
    res, _, _, _ = http_verify(handler)
    blob = json.dumps(res.report.to_dict()) + json.dumps([e.to_dict() for e in res.evidence])
    return "audit-token-review-0001" in blob, "token in report or evidence: %s" % ("audit-token-review-0001" in blob)


for name, fn in sorted((k, v) for k, v in dict(globals()).items()
                       if callable(v) and len(k) == 3 and k[0] in "ah" and k[1:].isdigit()):
    attempt(name.upper(), fn)
finish()
