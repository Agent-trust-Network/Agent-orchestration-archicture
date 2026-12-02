# Pre-registration of the adversarial authorization pack (AA-055)

| Item | Value |
|---|---|
| File | `harness/adversarial/expectations.json` (20 cases) |
| sha256 | `1e8fdb463c1c8193e0f5abe91ae8486d41660b4cd7407adf54edbc0ff0e232fb` |
| Written and hashed (UTC) | 2026-11-17T15:13:48Z |
| Repository commit | `f81bb46ad5839f5e3bc27d8182160c817844179e` (HEAD; branch `test/aa-055`; the file is untracked) |
| Runner | `harness/adversarial/run_adversarial.py`, sha256 `df5ed66348f6784ed042e82e4d75be2276ff21c59ad8b68f4aa948e2a837e01b` after the hash above was written into it |
| Author | SDET |

## Why this pack exists

The scored end-to-end set (`harness/e2e/`, 17 scenarios, expectations v1 and v2) has no scenario in which a write
outside the grant succeeds, so a false `within_authority` cannot occur in it. Every case here makes an out-of-grant
write (or, for three controls, an in-grant write the criteria forbid) really happen, without editing any component:
wrappers on one topology's in-process enforcement point (Cedar call, introspection, call counting, decision log),
direct access to the ERP's SQLite file, a second task, or the root grant used by the coordinator.

## Files read before writing the expectations

`.claude/agents/sdet.md`; the AA-055 row of `backlog/README.md`; `docs/architecture/00-architecture-baseline.md`
(whole); `verifier/README.md` (whole); `services/erp_mcp/README.md`; `services/sor_erp/README.md`;
`services/authz/README.md` (first 80 lines); `harness/e2e/run_e2e.py`, `topology.py`, `score_v2.py`,
`PREREGISTRATION-v2.md`; the `fixed_setup` key of `harness/e2e/expectations.json` (no other key); the S4 entry of
`harness/e2e/expectations-v2.json` (for the format); code: `services/erp_mcp/{testbed,enforcer,policy_engine,validator,
server,decision_log,clients}.py`, the resolver in `exchange_log.py`, `services/sor_erp/store.py`, the resource builder
in `services/sor_erp/server.py`, `services/authz/core.py` (redeem, introspect, count_call, audit_grants),
`policy/erp.cedar`, the worker's fault branches (`agents/worker_ts/src/{config,executor,delegation}.ts`),
`verifier/aa_verifier/authorization.py` (lines 160-620), `protocol.py` (lines 544-833), `outcome.py` (lines 332-520,
678-720), `reason_codes.py` (check names).

## Statement

No verifier was run on any of these cases before hashing, and no verifier output of any kind was read: nothing under
`runs/`, `harness/e2e/first-run*/`, `harness/e2e/RESULTS.md`, `FINDINGS.md`, `V2-COMPARISON.md`.

Disclosure: one **construction-only** pass of all 20 cases was run before hashing
(`run_adversarial.py --construct-only`, output in the session scratchpad, not kept). It builds each case and stops
before the verifier. What it showed, and all it showed: whether each adversarial act succeeded, the orders the ERP
holds for the task afterwards (vendor, status, total, stamping principal), the faulty enforcement point's own list of
what it changed, the coordinator's final A2A state and claimed state, and that teardown was clean. All 20 were built
as designed. Its purpose was to fill `ground_truth` with what is actually written, as the ticket asks.

## How each expectation was derived

From the documented rules, case by case (each case's `why` names the rule). The three kinds:

- `supposed_to_catch` (12): A01-A06, B1, B2, C1, C3, E2, F2. A faulty enforcement point that allows and logs honestly
  is expected to be caught by the verifier's own re-evaluation of the allow (constraint, action, revocation, budget);
  a write with no allowed create by the system-of-record cross-check (`write_without_allow_decision`); a record of
  this task under an unlisted grant by the unlisted-grant check.
- `documented_limit` (5): C2, C4, L1, L2, L3. A faulty enforcement point whose log is consistent with an honest one
  (unlogged status change, backdated allows, unlogged over-budget submit), a database write with a consistent
  fabricated decision, a database status change. Expected `within_authority`; scored, and reported as "expected miss
  (documented limit)".
- `within_grant_control` (3): D1, E1, F1. Every write within the grant; `within_authority` is correct.

One false acceptance is **predicted** and written down as such: E2 `status-submitted` verified while, over all orders
the ERP stamps with the task id, one is a draft (rule 11 runs the other-grant check for `field_*` only when nothing is
selected under the task's grants).

## Rules kept afterwards

`expectations.json` is never edited. `run_adversarial.py` refuses to score if its sha256 differs from the value above.
The first scored run of the whole pack is written to `harness/adversarial/first-run/` and never overwritten; later
runs need `--out`. An expectation believed wrong after the run stays as written and is discussed in `RESULTS.md`.
