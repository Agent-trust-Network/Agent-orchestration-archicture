# ENG-06 Coordinator timing test (AA-047, 100,000 delegations) fails on Linux for a reason in the test's own stub

| Field | Value |
|---|---|
| Type | Test |
| Priority | P1 |
| Status | In Progress (cause measured; one-line stub change on a branch that is in the control-plane thread's bundle, not in this repository (63d481e cannot be checked out here); the test still fails its 240 s limit, which is a separate decision below) |
| Security-sensitive | No for the stub. **Yes for the limit**: the assertion guards AA-047 (a bounded task store), so loosening it needs the independent reviewer |
| Implementer | sdet |
| Independent reviewer | independent-reviewer for any change to the two assertions |
| Branch from / worktree | the foundation branch; `eng/06-aa047-stub-delayed-ack` |
| Permitted paths | `agents/coordinator_py/tests/` |
| Depends on | none |
| Complexity | Small |

**User and job.** Anyone who needs the full suite to exit 0 on Linux, including CI (ENG-03).

**Problem and evidence.** `test_100000_delegations_through_the_running_worker_take_seconds_and_stay_flat` asserts
under 240 s. It took 4,753 s inside the full suite on 2026-11-28 and 4,442 s on 2026-12-02, and was read as "load".
It is not load [tested 2026-12-02, 4 cores, load average 0.2]:
- Each request takes 48.0 ms median (min 43.7, p95 51.5) with the client and the worker both nearly idle
  (10 % and 5 % CPU). 100,000 requests at 48 ms is 4,800 s.
- The test's stub authorization server (`agents/coordinator_py/tests/support.py`, `StubAuthz`) answers each
  redemption on a kept-alive HTTP/1.1 connection with two small writes (headers, then body). With Nagle's algorithm
  the second write waits for the acknowledgement of the first, which Linux delays by about 40 ms.
- With `disable_nagle_algorithm = True` on that stub handler and nothing else changed, the same request takes
  3.0 ms median (p95 5.0). Probe: `docs/handoff/cp-m1/evidence/aa047_probe.py`.
- TCP_NODELAY on the test's client and a new connection per request change nothing (47.9 and 47.8 ms): the delay is
  between the worker and the stub.

**Current code status.** Stub change written on `eng/06-aa047-stub-delayed-ack`. Committed as 63d481e. Full run with it: 277.77 s; the 240 s assertion **still fails**; flatness passes.

**Goal.** The test measures the worker's task store, not a 40 ms artefact of its own stub. **Non-goals.** Changing
the worker, the product servers, or what AA-047 requires.

**Affected contracts and consumers.** None. Test support code only.

**Trust boundary.** Unchanged.

**Acceptance criteria**
- Given the stub change, when the test runs alone on the reference machine, then the measured seconds at 1,000,
  10,000, 50,000 and 100,000 are recorded in `VERIFY.md`, and the flatness assertion (second 50,000 costs no more
  than twice the first) passes.
- The absolute limit of 240 s is then either kept (if the CI runner meets it) or replaced by a measured ratio,
  decided with the independent reviewer and recorded in the ticket. It is not changed on this branch.
- Given the change is reverted, the per-request time returns to about 48 ms on Linux.

**Negative and adversarial tests.** The existing test is the test. The AA-047 store bound is separately covered by
`agents/worker_ts/test/store.test.ts`.

**Verification commands.** `python -m unittest agents.coordinator_py.tests.test_aa047_task_store` run alone, with the
load average recorded.

**Rollout and rollback.** One commit; revert it.

**Out of scope.** `services/erp_mcp`'s 100,000-request test (1,115 s here): the same question should be asked of it,
not answered here [unverified].

**Evidence so far (not complete).** 63d481e on `eng/06-aa047-stub-delayed-ack`. `python -m unittest -v
agents.coordinator_py.tests.test_aa047_task_store`: 7 run, 1 failure, 288 s; marks 1,000: 3.49 s, 10,000: 28.58 s,
50,000: 137.52 s, 100,000: 277.77 s; 4 cores, load average 1.0 to 1.7 (a review was running). Log:
`docs/handoff/cp-m1/evidence/aa047-stub-nodelay-full.log`. Still owed: a run on an idle machine and on the CI
runner, the limit decision with the independent reviewer, and a review of the stub change.


**Second, separate measurement by the foundation thread (2026-12-02), same cause.** The test alone at 342ed83 on an
idle 4-core container: 37,850 requests after 1,795 s (47 ms each). `strace` on the worker: 42 ms of each request is
the wait between the stub's header segment and its body segment. A 4,000-request copy of the test: 190.4 s unchanged;
190.6 s with the buffering change made in `services/authz/server.py` instead (rules the product simulator out); 12.0 s
with `wbufsize = -1` on `StubAuthz`'s handler. Full run of the module with that change, uncommitted, at 342ed83: 7 run, 1 failure, 311 s; marks 1,000: 2.96 s,
10,000: 26.84 s, 50,000: 137.92 s, 100,000: 300.24 s (another suite shared the machine); flatness passes. The
alternative change duplicated 63d481e and was discarded; 63d481e is the one to review. Two threads now agree: with
the stall removed the test takes 278 to 300 s on this class of machine and **still fails 240 s**. The limit decision is open (D-F8).
