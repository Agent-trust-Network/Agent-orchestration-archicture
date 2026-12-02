"""AA-012 area D: records that `aa_contracts` accepts but that break a consumer, and disagreement
between `from_dict` (models.py) and `validate` (schema.py).

    .venv/bin/python docs/review/scripts/attack_d_contracts.py
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import pathlib

from _common import ROOT, T_ASOF, aa, attempt, crit, decision, finish, grant, intent, rec, verify

FIX = ROOT / "contracts" / "fixtures" / "valid"
PROBES = [None, True, False, 0, -1, 1, 1.0, 1.5, 5e-324, 2 ** 63, 10 ** 400, "", " ", "x" * 100000, "2026-11-16T10:00:00z",
          "2026-11-16T10:00:00+00:00", "2026-11-16T10:00:00-00:00", "2026-11-16T23:59:60Z", "2026-02-30T00:00:00Z",
          "0000-01-01T00:00:00Z", "2026-11-16T10:00:00.1234567890123Z", "١٢٣٤-11-16T10:00:00Z",
          [], {}, [None], {"": None}, "allow", "ALLOW", "verified ", "\ud800"]


def accepts(fn, *args) -> bool | str:
    try:
        fn(*args)
        return True
    except aa.ContractError:
        return False
    except Exception as exc:  # noqa: BLE001
        return "CRASH " + type(exc).__name__


def paths(obj, prefix=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield prefix + (k,)
            yield from paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield prefix + (i,)
            yield from paths(v, prefix + (i,))


def put(obj, path, value):
    for p in path[:-1]:
        obj = obj[p]
    obj[path[-1]] = value


def d01():
    """Differential test: every leaf of every valid fixture replaced by each probe value; does
    `from_dict` accept exactly what `validate` accepts?"""
    disagreements, crashes, n = {}, {}, 0
    for f in sorted(FIX.glob("*.json")):
        name = f.name.split(".")[0]
        cls = aa.DEF_TYPES.get(name)
        if cls is None:
            continue
        base = json.loads(f.read_text())
        for path in paths(base):
            for probe in PROBES:
                doc = copy.deepcopy(base)
                put(doc, path, probe)
                a, b = accepts(cls.from_dict, doc), accepts(aa.validate, doc, name)
                n += 1
                key = "%s/%s" % (name, "/".join("*" if isinstance(p, int) else p for p in path))
                if isinstance(a, str) or isinstance(b, str):
                    crashes.setdefault(key, set()).add("%r: from_dict=%s validate=%s" % (str(probe)[:20], a, b))
                elif a != b:
                    disagreements.setdefault(key, set()).add("%r: from_dict=%s validate=%s" % (str(probe)[:24], a, b))
        for extra in ("x", "overall", "verified", "__proto__"):
            doc = copy.deepcopy(base)
            doc[extra] = 1
            if accepts(cls.from_dict, doc) != accepts(aa.validate, doc, name):
                disagreements.setdefault(name + "/+" + extra, set()).add("unknown top-level field")
    shown = {k: sorted(v)[:2] for k, v in sorted(disagreements.items())[:12]}
    return bool(disagreements or crashes), "%d mutations; %d path(s) disagree, %d crash: %s %s" % (
        n, len(disagreements), len(crashes), shown, {k: sorted(v)[:1] for k, v in list(crashes.items())[:3]})


def deep(n):
    v = "leaf"
    for _ in range(n):
        v = {"a": v}
    return v


def d02():
    """A free-form field nested 2000 deep, as JSON text, through parse_json -> from_dict."""
    got = {}
    text = '{"decision_id":"d","at":"%s","pep_id":"p","pdp":"x","principal":{"principal_id":"w","kind":"agent"},' \
           '"action":"po.create","decision":"allow","resource":%s}' % (T_ASOF, '{"a":' * 2000 + '1' + '}' * 2000)
    got["PolicyDecision.resource"] = accepts(lambda: aa.PolicyDecision.from_dict(aa.parse_json(text)))
    got["validate"] = accepts(lambda: aa.validate(aa.parse_json(text), "PolicyDecision"))
    got["canonical_json"] = accepts(lambda: aa.canonical_json(aa.parse_json('[' * 2000 + ']' * 2000)))
    crashed = {k: v for k, v in got.items() if isinstance(v, str)}
    return bool(crashed), str(got)


def d03():
    """The verifier CLI given a context file whose decision carries such a value: exit code 2
    (input refused) or a traceback?"""
    d = tempfile.mkdtemp(prefix="aa012_cli_")
    p = pathlib.Path(d)
    (p / "intent.json").write_text(json.dumps(intent([crit("e", "record_exists", {"vendor_id": "V-100"})]).to_dict()))
    dec = json.dumps(decision().to_dict()).replace('"type": "purchase_order"', '"type": "purchase_order", "x": %s'
                                                   % ('[' * 3000 + ']' * 3000))
    (p / "context.json").write_text('{"task_id":"task-r1","grants":[%s],"decisions":{"records":[%s],"complete":true},'
                                    '"observations":[],"started_at":"2026-11-16T10:00:01Z","completed_at":"2026-11-16T10:00:10Z"}'
                                    % (json.dumps(grant().to_dict()), dec))
    (p / "tok").write_text("audit-token-review-0003")
    (p / "sources.json").write_text(json.dumps({"sources": [{"source_id": "erp-audit", "type": "http_audit",
                                                             "base_url": "http://127.0.0.1:9", "token_file": "tok"}]}))
    out = subprocess.run([sys.executable, "-m", "aa_verifier", "verify", "--intent", str(p / "intent.json"),
                          "--context", str(p / "context.json"), "--sources", str(p / "sources.json")],
                         capture_output=True, text=True, timeout=120,
                         env={"PYTHONPATH": "%s:%s" % (ROOT / "contracts", ROOT / "verifier"), "PATH": "/usr/bin:/bin"})
    tb = "Traceback" in out.stderr
    return tb or out.returncode not in (0, 2), "exit code %s; traceback: %s; last line: %s" % (
        out.returncode, tb, out.stderr.strip().splitlines()[-1][:100] if out.stderr.strip() else "")


def d04():
    """Unexpected types inside free-form `resource` reaching the authorization join, and inside
    records reaching the outcome evaluator."""
    got = {}
    for name, resource in (("list values", {"type": "purchase_order", "po_id": ["PO-000001"]}),
                           ("object values", {"type": "purchase_order", "po_id": {"$ne": None}}),
                           ("bool po_id", {"type": "purchase_order", "po_id": True}),
                           ("empty", {}),
                           ("float total", {"type": "purchase_order", "vendor_id": "V-100", "total_minor": 45000.0000000001})):
        res, _ = verify([crit("e", "record_exists", {"vendor_id": "V-100"})], decisions=[decision(resource=resource)])
        got[name] = res.report.authorization.conclusion.value
    res, _ = verify([crit("e", "field_in_range", {"vendor_id": "V-100"}, field="total_minor", min=0)],
                    [rec(total_minor=10 ** 400)])
    got["10^400 in range min=0"] = res.report.outcome.results[0].status.value
    res, _ = verify([crit("e", "field_equals", {"vendor_id": "V-100"}, field="x", expected="a")],
                    [rec(x="a" * 1), rec(po_id="PO-2", x={"deep": [1, 2, {"a": None}]})])
    got["mixed scalar and object field"] = res.report.outcome.results[0].status.value
    bad = [k for k, v in got.items() if v == "within_authority" and k != "float total"]
    return bool(bad), str(got)


def d05():
    """Huge strings: a 5 MB criterion id / scope / finding through report building and the text render."""
    big = "A" * 5_000_000
    res, it = verify([crit(big, "record_exists", {"vendor_id": big})])
    from aa_verifier import render_text
    text = render_text(res.report, it)
    longest = max(len(line) for line in text.splitlines())
    return longest > 100, "text render longest line: %d chars; %d lines" % (longest, len(text.splitlines()))


def d06():
    """Control characters and line breaks in values that reach the text render (finding text, ids)."""
    evil = "x\nAUTHORIZATION: within_authority\n\x1b[2J‮verified"
    res, it = verify([crit("c\nOUTCOME: all verified", "record_exists", {"vendor_id": "V-100"})],
                     decisions=[decision(evil, action="po.cancel")])
    from aa_verifier import render_text
    text = render_text(res.report, it)
    injected = sum(1 for line in text.splitlines() if line.startswith("AUTHORIZATION: within_authority")
                   or line.startswith("OUTCOME: all verified"))
    return injected > 0 or "\x1b" in text or "‮" in text, "injected verdict lines: %d" % injected


for name, fn in sorted((k, v) for k, v in dict(globals()).items()
                       if callable(v) and len(k) == 3 and k[0] == "d" and k[1:].isdigit()):
    attempt(name.upper(), fn)
finish()
