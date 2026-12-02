"""Round 3, part 5: the text render with the new findings and limit lines.

PASS = the promise holds. FAIL = a statement the reader needs is cut or dropped, a line is over
100 columns, or something reads as a combined verdict."""
from __future__ import annotations

import re
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from _c3 import (PEP, Stack, VerificationContext, aa, actions, attempt, az, finish, new_task, render_text, seven,  # noqa: E402
                 summary)
from aa_verifier.limits import DECISION_LOG_LIMIT  # noqa: E402
from aa_verifier.outcome import LIMIT_CHECK_SKIPPED, LIMIT_CHECK_WINDOWED  # noqa: E402

ACTS = actions(vendors=("V-100",), extra=("po.submit", "po.read"))
VERDICT_WORDS = re.compile(r"\b(overall|passed|pass|success|successful|score|compliant|approved|all (criteria )?verified|"
                           r"\d+ ?%|\d+ of \d+ verified|\d+/\d+)\b", re.I)


def flood(s, n, vendor, tag):
    from services.sor_erp.auth import CallerContext
    ctx = CallerContext(principal_id="coordinator-py", grant_id="grant-of-" + tag, task_id="task-of-" + tag)
    for i in range(n):
        s.tb.erp._store.create_po(ctx, vendor, "USD", [{"sku": "S", "qty": 1, "unit_price_minor": 100}], 100,
                                  "%s-%d" % (tag, i))


def setup(s, tag, calls=20):
    t = new_task(tag)
    started = aa.utc_now()
    root = s.root(t, permitted_actions=ACTS, max_calls=calls + 4, ttl_s=900)
    child = s.child(root, permitted_actions=ACTS, max_calls=calls, ttl_s=800)
    k = {"task": t, "started": started, "root": root, "child": child, "token": s.token("worker-ts", child["grant_id"])}
    err, out = s.create_po(k["token"], "k-" + t)
    s.submit(k["token"], out["purchase_order"]["po_id"])
    return k


def shape(text):
    lines = text.splitlines()
    return len(lines), max(len(x) for x in lines), [x for x in lines if VERDICT_WORDS.search(x)]


def main() -> None:
    with Stack() as s:
        def f01():
            k = setup(s, "f01")
            it = seven(k["task"], k["started"])
            r, _ = s.check(it, k["started"])
            text = render_text(r.report, it)
            n, width, verdicts = shape(text)
            trust = [x for x in text.splitlines() if "decision log is the enforcement point's own" in x]
            whole = any(DECISION_LOG_LIMIT in x for x in text.splitlines())
            fixed = [x for x in text.splitlines() if "Assumes an honest authorization server" in x]
            print("        trust line as printed: %r" % (trust[0] if trust else None))
            return (n > 50 or width > 100 or bool(verdicts) or not whole), \
                "plain honest S1: %d lines, widest %d, verdict-like lines %s; fixed trust line shown whole=%s; " \
                "decision-log trust statement shown=%s, shown whole=%s (it is %d chars, the line limit is 100)" % (
                    n, width, verdicts, bool(fixed) and not fixed[0].endswith("..."), bool(trust), whole,
                    len(DECISION_LOG_LIMIT))
        attempt("F01", f01)

        def f02():
            # a realistic busy report: old volume for the vendor (windowed check), 3 denied attempts, a retry
            flood(s, 5200, "V-100", "f02old")
            k = setup(s, "f02")
            for i in range(3):
                s.create_po(k["token"], "bad-%d" % i, vendor="V-104")
            flood(s, 5200, "V-103", "f02new")
            it = seven(k["task"], k["started"])
            r, _ = s.check(it, k["started"])
            text = render_text(r.report, it)
            n, width, verdicts = shape(text)
            lim = text.split("LIMITS\n")[1].splitlines()
            cut = [x for x in lim if x.endswith("...")]
            dropped = [x for x in lim if "more limit(s)" in x]
            need = {"windowed check": LIMIT_CHECK_WINDOWED, "skipped check": LIMIT_CHECK_SKIPPED,
                    "unlisted-grant check not made": "Records of this task under an unlisted grant were not looked for",
                    "decision-log trust": DECISION_LOG_LIMIT}
            in_json = {name: any(s_ in x or x.startswith(s_) for x in r.report.limits) for name, s_ in need.items()}
            readable = {}
            for name, s_ in need.items():
                key = {"windowed check": "older matching", "skipped check": "was not performed",
                       "unlisted-grant check not made": "were not looked for",
                       "decision-log trust": "is not detected"}[name]
                readable[name] = any(key in x for x in lim)
            print("        LIMITS as printed:\n" + "\n".join("        | " + x for x in lim))
            lost = [name for name in need if in_json[name] and not readable[name]]
            return bool(lost) or n > 50 or width > 100 or bool(verdicts), \
                "busy honest report (%s): %d lines, widest %d; %d limit lines cut with '...', %s; statements in the " \
                "JSON whose operative words are not in the text: %s" % (summary(r)[:70], n, width, len(cut),
                                                                         dropped or "none dropped", lost)
        attempt("F02", f02)

        def f03():
            # the caller pads its context so that the limit lines that matter fall off the text
            k = setup(s, "f03")
            flood(s, 5200, "V-103", "f03new")
            it = seven(k["task"], k["started"])
            junk_grant = aa.DelegationGrant.from_dict(dict(k["root"], task_id="some-other-task"))
            junk_obs = aa.ExecutionObservation.from_dict({
                "observation_id": aa.new_id("obs"), "task_id": "some-other-task", "at": aa.utc_now(),
                "kind": "agent_claim", "source_class": "self_reported", "data": {"claimed_state": "completed"}})
            eng = s.build(it)
            r = eng.verify(VerificationContext(task_id=k["task"], observations=(junk_obs,), started_at=k["started"],
                                               completed_at=aa.utc_now(), grants=(junk_grant,)))
            text = render_text(r.report, it)
            lim = text.split("LIMITS\n")[1].splitlines()
            shown_trust = any("decision log is the enforcement" in x for x in lim)
            shown_skip = any("unlisted grant" in x for x in lim)
            print("        LIMITS as printed:\n" + "\n".join("        | " + x for x in lim))
            return not shown_trust or not shown_skip, \
                "caller adds a foreign grant and a foreign observation: decision-log trust line shown=%s, " \
                "'unlisted grant not looked for' shown=%s; %s" % (shown_trust, shown_skip, lim[-1].strip())
        attempt("F03", f03)

    finish()


if __name__ == "__main__":
    main()
