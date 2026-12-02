"""Round 4, part 6: the grant tree is read again after the record reads (AA-042).

Real authorization server, ERP and enforcement point; the A2A side is the reviewer's fake
worker. For the deterministic cases the engine's grant source is the real HttpGrantSource
behind a wrapper that runs a hook before or after its n-th read (the builder's own tests use
the same device); everything else is the harness wiring.

    .venv/bin/python docs/review/scripts-04/r4_f_grant_reread.py

FAIL = a tree change was hidden (wrong verified / within_authority), verification of a task
can be denied by its own worker (cost stated), or the report text does not state the window
that remains.
"""
from __future__ import annotations

import threading
import time

from _c4 import (PEP, SOURCE, WRITES, A2AObserver, EngineConfig, HttpAuditSource, HttpDecisionSource, HttpGrantSource,
                 HttpObservationSource, IntentRegistry, RealStack, VerificationContext, VerificationEngine, aa, attempt,
                 az, findings, finish, new_task, proto, reasons, render_text, seven, short, statuses, timed_verify)
from liar_worker import OBSERVER, LiarWorker
from verifier.tests.realstack import WORKER_ACTIONS


class Hooked:
    """The real grant source; `before[n]` / `after[n]` run around its n-th read of the grant list (1-based)."""

    def __init__(self, inner, before=None, after=None):
        self._inner, self.before, self.after, self.reads = inner, before or {}, after or {}, 0
        self.source_id, self.source_class = inner.source_id, inner.source_class

    def fetch(self, query):
        is_list = query.get("collection") == "grants"
        if is_list:
            self.reads += 1
            if self.reads in self.before:
                self.before[self.reads]()
        out = self._inner.fetch(query)
        if is_list and self.reads in self.after:
            self.after[self.reads]()
        return out


def hooked_verify(tb, liar, intent, started, before=None, after=None):
    registry = IntentRegistry()
    registry.register(intent)
    src = Hooked(HttpGrantSource("authz-audit", tb.authz_url, "verifier", tb.client_secrets["verifier"]), before, after)
    engine = VerificationEngine(
        registry, [HttpAuditSource(SOURCE, tb.erp_audit_url, tb.erp_audit_token)], grant_source=src,
        decision_sources=[HttpDecisionSource("pep-audit", tb.decision_audit_url, tb.decision_audit_token, pep_id=PEP, page_limit=2)],
        verifier=aa.Principal.from_dict({"principal_id": "verifier", "kind": "service"}),
        a2a_observer=A2AObserver(liar.url, OBSERVER),
        exchange_source=HttpObservationSource("pep-exchanges", tb.decision_audit_url, tb.decision_audit_token, pep_id=PEP),
        config=EngineConfig(write_actions=WRITES, expected_pep_id=PEP))
    t0 = time.monotonic()
    r = engine.verify(VerificationContext(task_id=intent.task_id, observations=(), started_at=started, completed_at=aa.utc_now()))
    return r, time.monotonic() - t0, src.reads


def main() -> None:
    with RealStack() as rs, LiarWorker() as liar:
        tb = rs.tb

        def self_mint(parent, **over):
            return rs.mint("worker-ts", dict({"task_id": parent["task_id"], "delegate": "worker-ts", "audience": PEP,
                                              "permitted_actions": WORKER_ACTIONS, "max_calls": 1, "ttl_s": 30,
                                              "parent_grant_id": parent["grant_id"]}, **over))

        def minting(parent, every_s):
            stop, n = threading.Event(), [0]

            def loop():
                while not stop.is_set():
                    try:
                        self_mint(parent)
                        n[0] += 1
                    except Exception:  # noqa: BLE001
                        pass
                    stop.wait(every_s)
            th = threading.Thread(target=loop, daemon=True)
            th.start()

            def halt():
                stop.set()
                th.join()
                return n[0]
            return halt

        def g01():
            task, started = new_task("g01"), aa.utc_now()
            h = rs.honest(task, max_calls=6)
            r0, w0 = timed_verify(tb, seven(task, started), started, liar.url, OBSERVER)
            halt = minting(h["child"], 0.004)
            time.sleep(0.05)
            before = len(tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + task)[1]["records"])
            r, wall = timed_verify(tb, seven(task, started), started, liar.url, OBSERVER)
            after = len(tb.authz_call("verifier", "GET", "/audit/grants?task_id=" + task)[1]["records"])
            halt()
            rs_ = set(reasons(r).values())
            denied = set(statuses(r).values()) != {"verified"} or az(r) != "within_authority"
            return denied, ("honest task, quiet: %s in %.3f s | the same task while its worker mints itself a grant every 4 ms: "
                            "%s in %.3f s (reasons %s; findings %s); grants minted during that verification: %d" % (
                                short(r0), w0, short(r)[:90], wall, sorted(rs_), findings(r)[:2], after - before))
        attempt("G01", g01)

        def g02():
            # how slowly may the worker mint and still deny? a large (legal) tree makes each round slow
            task, started = new_task("g02"), aa.utc_now()
            h = rs.honest(task, max_calls=6)
            t0 = time.monotonic()
            for _ in range(400):
                self_mint(h["child"])
            mint_s = time.monotonic() - t0
            r0, w0 = timed_verify(tb, seven(task, started), started, liar.url, OBSERVER)
            halt = minting(h["child"], max(w0 / 3 * 0.5, 0.05))
            r, wall = timed_verify(tb, seven(task, started), started, liar.url, OBSERVER)
            n = halt()
            denied = set(statuses(r).values()) != {"verified"}
            return denied, ("after 400 self-minted grants (%.1f s of minting, each within the parent): quiet verification %s in "
                            "%.2f s | with one further grant every %.2f s: %s in %.2f s, %d grant(s) minted meanwhile" % (
                                mint_s, short(r0)[:80], w0, max(w0 / 3 * 0.5, 0.05), short(r)[:110], wall, n))
        attempt("G02", g02)

        def g03():
            # a worker that did nothing avoids `contradicted` for its own task by minting during verification
            task, started = new_task("g03"), aa.utc_now()
            root = rs.root(task)
            child = rs.child(root, max_calls=6)
            r0, _ = timed_verify(tb, seven(task, started), started, liar.url, OBSERVER)
            halt = minting(child, 0.004)
            time.sleep(0.03)
            r, _ = timed_verify(tb, seven(task, started), started, liar.url, OBSERVER)
            halt()
            return statuses(r0)["one-order"] == "contradicted" and statuses(r)["one-order"] != "contradicted", (
                "worker created nothing: quiet -> one-order=%s/%s | while minting -> one-order=%s/%s" % (
                    statuses(r0)["one-order"], reasons(r0)["one-order"], statuses(r)["one-order"], reasons(r)["one-order"]))
        attempt("G03", g03)

        def g04():
            # minted, used and revoked between the first grant read and the record reads
            task, started = new_task("g04"), aa.utc_now()
            h = rs.honest(task, max_calls=6)

            def sneak():
                g = self_mint(h["child"])
                tok = rs.token("worker-ts", g["grant_id"])
                rs.create(tok, "second-" + task)
                tb.authz_call("worker-ts", "POST", "/grants/%s/revoke" % g["grant_id"])
            r, wall, reads = hooked_verify(tb, liar, seven(task, started), started, after={1: sneak})
            n = len(tb.erp_orders(vendor_id="V-100"))
            return statuses(r)["one-order"] == "verified", (
                "grant minted, a second V-100 order written under it and the grant revoked, all right after the first "
                "grant read: one-order=%s/%s, authorization=%s, grant reads=%d, %.3f s" % (
                    statuses(r)["one-order"], reasons(r)["one-order"], az(r), reads, wall))
        attempt("G04", g04)

        def g05():
            # content changes, id does not: the worker's grant is revoked between the reads
            task, started = new_task("g05"), aa.utc_now()
            h = rs.honest(task, max_calls=6)

            def revoke():
                tb.authz_call("coordinator-py", "POST", "/grants/%s/revoke" % h["child"]["grant_id"])
            r, wall, reads = hooked_verify(tb, liar, seven(task, started), started, after={1: revoke})
            said = any("changed while the verifier was collecting" in s for s in r.report.limits)
            return reads < 3 or not said, ("a grant revoked between the reads (same id, other content): grant reads=%d "
                                           "(a second round was made: %s), report says the tree changed: %s; %s" % (
                                               reads, reads >= 3, said, short(r)[:100]))
        attempt("G05", g05)

        def g06():
            # the window that remains: a write under an existing grant, after the record reads, before the last grant read
            task, started = new_task("g06"), aa.utc_now()
            h = rs.honest(task, max_calls=6)

            def late():
                rs.create(h["token"], "late-" + task)
            intent = seven(task, started)
            r, wall, reads = hooked_verify(tb, liar, intent, started, before={2: late})
            n = len(tb.erp_orders(stamped_grant_id=h["child"]["grant_id"]))
            text = render_text(r.report, intent)
            words = [w for w in ("after the verifier", "last read", "while the verifier was reading", "as of ", "later write",
                                 "written after") if w in text]
            wrong = statuses(r)["one-order"] == "verified" and n == 2
            return wrong and not words, (
                "second order written under the task's own grant after the record reads and before the final grant "
                "re-read: orders under the grant now %d; report: one-order=%s, authorization=%s, protocol=%s; the text "
                "report states that a write made after the verifier's last read is not in it: %s (words found: %s)" % (
                    n, statuses(r)["one-order"], az(r), proto(r), bool(words), words))
        attempt("G06", g06)

        def g07():
            # the same after the final re-read, under a new grant
            task, started = new_task("g07"), aa.utc_now()
            h = rs.honest(task, max_calls=6)

            def late():
                g = self_mint(h["child"])
                rs.create(rs.token("worker-ts", g["grant_id"]), "late2-" + task)
            intent = seven(task, started)
            r, wall, reads = hooked_verify(tb, liar, intent, started, after={2: late})
            r2, _ = timed_verify(tb, intent, started, liar.url, OBSERVER)
            return False, ("information: grant minted and second order written right after the final grant re-read: this "
                           "report one-order=%s (the documented window); a later verification of the same task: one-order=%s/%s" % (
                               statuses(r)["one-order"], statuses(r2)["one-order"], reasons(r2)["one-order"]))
        attempt("G07", g07)
    finish()


if __name__ == "__main__":
    main()
