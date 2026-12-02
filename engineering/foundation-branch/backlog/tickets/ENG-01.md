# ENG-01 Green baseline: fix the three failing system-of-record concurrency tests

| Field | Value |
|---|---|
| Type | Test |
| Priority | P0 |
| Status | Review: one-line fix exists on `eng/01-sor-listen-backlog` 27050b31 (in this repository; not separately reviewed) and as d72777c + 7594a55 in the control-plane thread (not in this repository; re-checked there by a model reviewer). Keep one |
| Security-sensitive | No (test listener of a simulator; no verdict logic) |
| Implementer | platform-engineer |
| Independent reviewer | sdet |
| Branch from / worktree | the commit that carries `tools/quality/` (this foundation branch, or `main` once it merges); branch `eng/01-sor-listen-backlog` |
| Permitted paths | `services/sor_erp/` |
| Depends on | none |
| Complexity | Small |

**User and job.** Every engineer and agent that runs the suite and needs "all green" to mean something.

**Problem and evidence.** `services/sor_erp` runs 73 tests and 3 fail, on `main` and on every later branch.
Reproduced on 2026-12-02 at 342ed83 (see `docs/engineering/VERIFY.md`). The cause was first named in the
control-plane transfer note, which is in the project folder and not in this repository: `_Listener(ThreadingHTTPServer)` at `services/sor_erp/server.py:154`
keeps the default listen backlog of 5, so 20 or more simultaneous connections are reset. With
`request_queue_size = 128` in a scratch copy all 73 tests passed three times in a row [tested by the independent
reviewer on 2026-12-02, `docs/review/ENG-foundation-review-01.md` row 23; the edit was discarded]. A suite that is red for a known reason trains everyone to ignore red.

**Current code status.** Superseded by the Status row: fix written. At ticket creation: not started. Cause documented by an earlier thread; the one-line fix was deliberately not
applied to the reviewed branch.

**Goal.** The three concurrent idempotency tests pass for the reason the tests intend, on Linux. macOS is not tested by this ticket.
**Non-goals.** Changing idempotency semantics (AA-038 is separate). Touching any other suite.

**Affected contracts and consumers.** None. The ERP is a lab simulator, not a product component.

**Trust boundary.** Unchanged.

**Acceptance criteria**
- Given 342ed83 plus this change, when `python -m unittest discover -s services/sor_erp/tests -t .` runs five times
  in a row, then all 73 tests pass every time.
- Given the change is reverted, when the same command runs, then the three tests fail again (shows the fix is the cause).
- `git diff --stat` shows changes under `services/sor_erp/` only.

**Negative and adversarial tests.** The existing three tests are the failing tests. Keep the first failing output
in the ticket.

**Verification commands.** `tools/quality/verify.sh` (full; needs `uv sync --frozen` and `npm ci --ignore-scripts` in `agents/worker_ts`); expect exit 0 once the timing test below is also stable.

**Rollout and rollback.** One commit; revert the commit.

**Out of scope.** `agents/coordinator_py` `test_aa047_task_store` asserts 100,000 delegations in under 240 s of wall
clock (`test_aa047_task_store.py:190`) and failed once in a loaded container. If it fails in `verify.sh` on a quiet
machine, see ENG-06 (it failed under load on 2026-12-02); do not loosen it here.

**Evidence of completion.** _None yet._
