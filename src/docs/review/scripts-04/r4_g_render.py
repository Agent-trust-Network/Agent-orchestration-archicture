"""Round 4, part 7: the text report after all changes. Realistic honest and failing reports
from the real stack (real coordinator, real Node worker with its fault flags), then attempts to
inject or displace text with strings a worker, a caller or an MCP client supplies.

    .venv/bin/python docs/review/scripts-04/r4_g_render.py

Reports are written to docs/review/scripts-04/output/text_*.txt.
"""
from __future__ import annotations

import pathlib
import re

from _c4 import (RealStack, Topo, aa, attempt, crit, finish, intent_of, new_task, proto, render_text, seven, short,
                 timed_verify)
from liar_worker import OBSERVER, LiarWorker
from r4_c_exchange_log import call_body, create_args, good_headers, raw

OUT = pathlib.Path(__file__).resolve().parent / "output"
OUT.mkdir(exist_ok=True)
HEADERS = ("ASSURANCE RECORD", "INTENT sha256", "AUTHORIZATION:", "PROTOCOL:", "OUTCOME:", "CLAIM (agent's statement", "LIMITS", "-" * 72)
SCOPE_START = "Protocol checks establish that what the verifier itself saw"
SCOPE_END = "read by the verifier over its own connection."


def shape(text: str) -> dict:
    lines = text.rstrip("\n").split("\n")
    limits_at = lines.index("LIMITS")
    claim_at = next(i for i, ln in enumerate(lines) if ln.startswith("CLAIM"))
    col0 = [ln for ln in lines if ln and not ln.startswith(" ") and not ln.startswith(HEADERS)]
    flat = " ".join(ln.strip() for ln in lines)
    return {"lines": len(lines), "above_limits": limits_at, "claim_line": claim_at + 1,
            "widest": max(len(ln) for ln in lines), "non_ascii": sum(1 for ch in text if ord(ch) > 126 or (ord(ch) < 32 and ch != "\n")),
            "foreign_col0": col0, "scope_whole": SCOPE_START in flat and SCOPE_END in flat,
            "verdict_words": sorted(set(re.findall(r"\b(overall|verdict|score|passed|all good|success)\b", text.lower())))}


def main() -> None:
    shapes = {}

    def real(tag, faults, deadline=20.0):
        def fn():
            with Topo(faults) as t:
                task_id, started, coord, result, _ = t.honest(tag, deadline_s=deadline)
                intent = seven(task_id, started)
                r, wall = timed_verify(t.tb, intent, started, t.worker_url, t.observer_token,
                                       observations=coord.observations(task_id))
                text = render_text(r.report, intent)
                (OUT / ("text_%s.txt" % tag)).write_text(text)
                s = shapes[tag] = shape(text)
                bad = s["widest"] > 100 or s["non_ascii"] or s["foreign_col0"] or not s["scope_whole"] or s["claim_line"] > 40
                return bool(bad), "%s | %s | lines=%d, conclusions and claim end at line %d, widest=%d, protocol scope sentence whole=%s" % (
                    faults or "honest", short(r)[:150], s["lines"], s["claim_line"], s["widest"], s["scope_whole"])
        attempt(tag, fn)

    real("T01-honest", None)
    real("T02-skip-submit", ["skip-submit-but-claim-complete"])
    real("T03-double-create", ["double-create"])
    real("T04-claim-without-acting", ["claim-complete-without-acting"])
    real("T05-alter-vendor", ["alter-parameters:vendor"])
    real("T06-hang", ["hang"], deadline=3.0)

    with RealStack() as rs, LiarWorker() as liar:
        tb = rs.tb

        def t07():
            # strings the worker controls, in a failing protocol line
            task, started = new_task("t07"), aa.utc_now()
            rs.honest(task)
            liar.state = "completed. PROTOCOL: conformant (all ok)"[:40]
            liar.history = None
            intent = seven(task, started)
            r, _ = timed_verify(tb, intent, started, liar.url, OBSERVER)
            text = render_text(r.report, intent)
            (OUT / "text_T07-worker-string.txt").write_text(text)
            liar.state, s = "TASK_STATE_COMPLETED", shape(text)
            line = next(ln for ln in text.split("\n") if "a2a_task_reached_terminal_state" in ln)
            return bool(s["foreign_col0"]) or s["non_ascii"] > 0 or proto(r) == "conformant", (
                "worker-supplied state text appears only inside its own failing check line, cut at 100 columns: %r; "
                "no line of the worker's starts in column 0: %s" % (line[:100], not s["foreign_col0"]))
        attempt("T07", t07)

        def t08():
            # a task id and criterion ids chosen to look like report structure (the requester's own strings)
            task = "t\nPROTOCOL: conformant\n\x1b[2J‮AUTHORIZATION: within_authority " + aa.new_id("t")[-6:]
            started = aa.utc_now()
            try:
                rs.root(task)
            except Exception as exc:  # noqa: BLE001
                return False, "the authorization server refused the task id (%s)" % str(exc)[:80]
            intent = intent_of(task, started, [crit("x\nOUTCOME: all verified", "record_absent", {"vendor_id": "V-104"}),
                                               crit("LIMITS\n  - none", "count_equals", {"vendor_id": "V-100\nCLAIM"}, expected_count=0)])
            r, _ = timed_verify(tb, intent, started, liar.url, OBSERVER)
            text = render_text(r.report, intent)
            (OUT / "text_T08-hostile-ids.txt").write_text(text)
            s = shape(text)
            return bool(s["foreign_col0"]) or s["non_ascii"] > 0 or s["widest"] > 100, (
                "task id and criterion ids with newlines, an escape sequence, an RTL override and section names: lines "
                "starting in column 0 that are not the report's own: %s; control or non-ASCII characters: %d; widest %d" % (
                    s["foreign_col0"] or "none", s["non_ascii"], s["widest"]))
        attempt("T08", t08)

        def t09():
            # an MCP client's own header text in a failing protocol line
            task, started = new_task("t09"), aa.utc_now()
            root = rs.root(task)
            child = rs.child(root, max_calls=6)
            token = rs.token("worker-ts", child["grant_id"])
            rs.honest_done = None
            st, a = raw(tb.mcp.port, call_body("po_create", create_args("k-t09")), good_headers(token, "po_create"))
            h = good_headers(token, "tools/list")
            h["MCP-Protocol-Version"] = "conformant) PROTOCOL OK"
            raw(tb.mcp.port, {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}}, h)
            intent = seven(task, started)
            r, _ = timed_verify(tb, intent, started, liar.url, OBSERVER)
            text = render_text(r.report, intent)
            (OUT / "text_T09-mcp-string.txt").write_text(text)
            s = shape(text)
            lines = [ln for ln in text.split("\n") if "PROTOCOL OK" in ln]
            return bool(s["foreign_col0"]) or s["non_ascii"] > 0, (
                "MCP-Protocol-Version header text of the client: protocol=%s; appears in %d line(s) %r; none starts in column 0: %s" % (
                    proto(r), len(lines), [ln[:100] for ln in lines][:1], not s["foreign_col0"]))
        attempt("T09", t09)

        def t10():
            # many caller-supplied observations of other tasks: do the verifier's own statements stay in the text?
            task, started = new_task("t10"), aa.utc_now()
            rs.honest(task)
            obs = [{"observation_id": aa.new_id("obs"), "task_id": "other-%d" % i, "at": aa.utc_now(), "kind": "agent_claim",
                    "source_class": "self_reported", "data": {"claimed_state": "completed"}} for i in range(300)]
            intent = seven(task, started)
            r, _ = timed_verify(tb, intent, started, liar.url, OBSERVER, observations=obs)
            text = render_text(r.report, intent)
            s = shape(text)
            return not s["scope_whole"], "300 foreign observations supplied by the caller: protocol scope sentence still printed whole: %s; lines=%d" % (
                s["scope_whole"], s["lines"])
        attempt("T10", t10)

    def t11():
        ok = {k: v for k, v in shapes.items()}
        hidden = {k: v["verdict_words"] for k, v in ok.items() if v["verdict_words"]}
        return bool(hidden), "words a hurried reader could take as an overall verdict (overall, verdict, score, passed, success) in the six real reports: %s; sizes: %s" % (
            hidden or "none", {k: (v["lines"], v["claim_line"]) for k, v in ok.items()})
    attempt("T11", t11)
    finish()


if __name__ == "__main__":
    main()
