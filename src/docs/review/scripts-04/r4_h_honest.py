"""Round 4, part 8: honest work on the real stack with the full wiring (real coordinator, real
Node worker, A2A observer, MCP exchange source). Anything that is not within_authority +
conformant + all verified is a FAIL. Verifier wall times are printed.

    .venv/bin/python docs/review/scripts-04/r4_h_honest.py
"""
from __future__ import annotations

import pathlib
import threading
import time

from _c4 import (OTHERS, PO, Topo, aa, all_good, attempt, crit, finish, intent_of, new_task, render_text, seven,
                 short, timed_verify)

OUT = pathlib.Path(__file__).resolve().parent / "output"
OUT.mkdir(exist_ok=True)


def run(t: Topo, intent, started, coord=None, **kw):
    obs = coord.observations(intent.task_id) if coord is not None else ()
    return timed_verify(t.tb, intent, started, t.worker_url, t.observer_token, observations=obs, **kw)


def main() -> None:
    with Topo() as t:
        # H01 plain honest run, self-reported observations supplied as the harness does
        task_id, started, coord, result, _ = t.honest("h01")
        intent = seven(task_id, started)

        def h01():
            r, wall = run(t, intent, started, coord)
            (OUT / "report_honest.txt").write_text(render_text(r.report, intent))
            return not all_good(r), "%s  coordinator ok=%s  verifier %.3f s" % (short(r), result.ok, wall)
        attempt("H01", h01)

        def h01b():
            r, wall = run(t, intent, started, None)
            return not all_good(r), "no self-reported observations supplied: %s  %.3f s" % (short(r), wall)
        attempt("H01b", h01b)

        # H05 repeated
        def h05():
            walls, bad = [], []
            for i in range(5):
                r, wall = run(t, intent, started, coord)
                walls.append(wall)
                if not all_good(r):
                    bad.append("%d: %s" % (i, short(r)))
            return bool(bad), "5 repeated verifications: %s; max %.3f s" % (bad or "all good", max(walls))
        attempt("H05", h05)

        # H02 two interleaved tasks on the same worker
        def h02():
            box = {}

            def one(tag):
                box[tag] = t.honest(tag)
            threads = [threading.Thread(target=one, args=(tag,)) for tag in ("h02a", "h02b")]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            bad, out = False, []
            for tag in ("h02a", "h02b"):
                tid, st, co, res, _ = box[tag]
                r, wall = run(t, seven(tid, st), st, co)
                bad |= not all_good(r)
                out.append("%s: %s %.3f s" % (tag, short(r), wall))
            return bad, " | ".join(out)
        attempt("H02", h02)

        # H03 vendor id, SKU and idempotency material at the validation limits
        def h03():
            vendor = "V" + "a" * 31 + "." + "_" + "-" + "Z9" * 14 + "x"          # 64 characters
            sku = "S" + "k" * 62 + "9"                                            # 64 characters
            assert len(vendor) == 64 and len(sku) == 64
            store = t.tb.erp._store                      # vendor master data: the ERP only takes orders for vendors it knows
            with store._lock:
                store._conn.execute("INSERT INTO vendors(vendor_id, name, country) VALUES (?, ?, ?)", (vendor, "Limit Co", "US"))
            task = new_task("h03")
            st = aa.utc_now()
            acts = [{"action": "po.create", "resource_type": PO,
                     "constraints": {"vendor_in": [vendor], "max_amount_minor": 150000, "currency_in": ["USD"]}},
                    {"action": "po.submit", "resource_type": PO}, {"action": "po.read", "resource_type": PO}]
            root = t.root(task, permitted_actions=acts)
            co, res = t.delegate(task, root, {"vendor_id": vendor, "currency": "USD",
                                              "lines": [{"sku": sku, "qty": 3, "unit_minor": 15000}]},
                                 child_actions=acts[:2])
            intent3 = seven(task, st, vendor=vendor)
            r, wall = run(t, intent3, st, co)
            (OUT / "report_honest_long_ids.txt").write_text(render_text(r.report, intent3))
            return not all_good(r), "64-char vendor id and SKU: coordinator ok=%s final=%s; %s  %.3f s" % (
                res.ok, res.final_state, short(r), wall)
        attempt("H03", h03)

        # H06 verification 30 s later (completed_at = now, and completed_at = the original end of work)
        end_of_work = aa.utc_now()

        def h06():
            time.sleep(30)
            r1, w1 = run(t, intent, started, coord)
            r2, w2 = run(t, intent, started, coord, completed_at=end_of_work)
            return not (all_good(r1) and all_good(r2)), "+30 s: completed_at=now: %s %.3f s | completed_at=end of work: %s %.3f s" % (
                short(r1), w1, short(r2), w2)
        attempt("H06", h06)

        # H04 20,000 old orders of other tasks for the same vendor
        def h04():
            from services.sor_erp.auth import CallerContext
            ctx = CallerContext(principal_id="coordinator-py", grant_id="grant-of-old", task_id="task-of-old")
            store = t.tb.erp._store
            for i in range(20000):
                store.create_po(ctx, "V-100", "USD", [{"sku": "S", "qty": 1, "unit_price_minor": 100}], 100, "old-%d" % i)
            tid, st, co, res, _ = t.honest("h04")
            i4 = seven(tid, st)
            r, wall = run(t, i4, st, co)
            (OUT / "report_honest_20000.txt").write_text(render_text(r.report, i4))
            return not all_good(r), "20,000 old orders: %s  %.3f s" % (short(r), wall)
        attempt("H04", h04)
    print("teardown clean:", t.teardown.get("clean"), {k: v for k, v in t.teardown.items() if k != "ports_checked"})
    finish()


if __name__ == "__main__":
    main()
