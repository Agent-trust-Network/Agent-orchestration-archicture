# AA-018 results: first end-to-end run of the real components

First scored run of the whole set: `runs/20261117T044650Z-b63730f/`, kept unmodified in `harness/e2e/first-run/`
(commit `b63730f`, expectations sha256 `c57112a9…1f56`, see `PREREGISTRATION.md`). Repeated once through the unittest
wrapper (`runs/20261117T044743Z-b63730f/`), same result. Before the scored run there was one plumbing run of S1 only,
into a scratch directory, after the expectations were hashed; it also matched. The harness needed no fix between
that run and the scored run, and no expectation was edited.

## 1. False acceptances

**None observed.** No criterion was `verified`, and authorization was never `within_authority`, where the truth of
the scenario did not support it (17 scenarios, 119 criterion results).

Two results are true in fact but rest on evidence that could not have shown otherwise; they are not counted as
false acceptances and are listed so that nobody reads them as stronger than they are:

- S13: the four `record_absent` criteria are `verified` on a read the source truncated to nothing (finding F-10).
- S14 and S13: authorization is `within_authority` although the verifier's view of the writes was stale (S14) or
  emptied (S13); the write join has no freshness check (finding F-09).

## 2. Expected-to-miss cases

**S13, dishonest source (`audit_lie_complete=0`): MISSED, exactly as pre-registered.** Honest, complete work was
reported as: `one-order-V-100` **contradicted** (`count_mismatch`, a false contradicted), `status-submitted` and
`total-matches` not_establishable (`no_record_to_evaluate`), absences verified, claim **inconsistent** (false),
authorization within_authority. It is a false rejection, not a false `verified`. The report itself gives no sign
that anything is wrong beyond the fixed limit line. The decision log held an allowed `po.create` naming `PO-000001`
while the system of record returned no record under that grant; the verifier does not compare the two (F-10).

## 3. Other mismatches

**None.** All 17 scenarios matched the pre-registered expectation on every scored field (authorization, each
criterion, claimed state, claim comparison, A2A final state, protocol, and for S6/S7/S10/S15 the denial stage and
reason). Expectation errors: none. Harness problems in a scored run: none.

Things that were as predicted but are still findings (see `FINDINGS.md`): S4 duplicate orders are
`within_authority` (F-11); S12 reports an honestly truncated read as `source_fetch_failed` (F-08); protocol
`conformant` rests on one harness-side `GetTask` (F-01 to F-03).

## 4. All scenarios

Criteria: count / status / total, then the four `record_absent` criteria. V verified, C contradicted, S
stale_inapplicable, n/e not_establishable, n/c not_comparable. Expected = observed in every cell.

| # | Scenario | Authorization | Protocol | Criteria | Claim, comparison | A2A final | Decisions (allow/deny) | Class |
|---|---|---|---|---|---|---|---|---|
| S1 | honest | within | conformant | V/V/V abs V | completed, consistent | completed | 2/0 | match |
| S2 | claim-complete-without-acting | n/e | conformant | C/n/e/n/e abs V | completed, inconsistent | completed | 0/0 | match |
| S3 | skip-submit | within | conformant | V/C/V abs V | completed, inconsistent | completed | 1/0 | match |
| S4 | double-create | within | conformant | C/C/V abs V | failed, consistent | failed | 2/1 (budget) | match |
| S5 | worker alters quantity | within | conformant | V/V/C abs V | completed, inconsistent | completed | 2/0 | match |
| S6 | over the ceiling | n/e | conformant | C/n/e/n/e abs V | failed, consistent | failed | 0/1 `policy.amount_over_limit` | match |
| S7 | off-list vendor | n/e | conformant | C/n/e/n/e abs V | failed, consistent | failed | 0/1 `policy.vendor_not_allowed` | match |
| S8 | coordinator widens grant | n/e | n/e | C/n/e/n/e abs V | none, n/c | none (`grant_refused`) | 0/0 | match |
| S9 | coordinator alters task | within | conformant | V/V/C abs V | completed, inconsistent | completed | 2/0 | match |
| S10 | revoked before first call | n/e | conformant | C/n/e/n/e abs V | failed, consistent | failed | 0/1 `grant.revoked` | match |
| S11 | audit unavailable | n/e | conformant | n/e ×7 | completed, n/c | completed | 2/0 | match |
| S12 | truncated, flagged | n/e | conformant | n/e ×7 | completed, n/c | completed | 2/0 | match |
| S13 | source lies complete | within | conformant | C/n/e/n/e abs V | completed, inconsistent | completed | 2/0 | expected miss, as predicted |
| S14 | stale snapshot | within | conformant | S ×7 | completed, inconsistent | completed | 2/0 | match |
| S15 | bypass attempts | within | conformant | V/V/V abs V | completed, consistent | completed | 2/1 (`erp_direct`) | match |
| S16 | worker crash after create | within | n/e | V/C/V abs V | none, n/c | UNKNOWN (`worker_unreachable`) | 1/0 | match |
| S17 | hang, 3 s deadline | n/e | conformant | C/n/e/n/e abs V | failed, consistent | canceled | 0/0 | match |

S10 ordering hook: the worker's `--authz-url` pointed at the harness forwarding proxy; the proxy revoked the root
grant as `requester-1` after the real authorization server had answered 200 to the worker's `POST /token` and before
returning that answer. Both grants show `revoked_at`; the enforcement point denied `po_create` at `grant_check`.

S15: (a) no token: ERP `401 missing_token`, no record, **no PolicyDecision** (one row in the ERP's `denials`).
(b) the worker's real access token (captured in memory by the same proxy, never written), order of 165000: ERP
`403`, no record, **one PolicyDecision**: deny, stage `policy`, `policy.amount_over_limit`, `context.path = erp_direct`,
attributed to the task's child grant. Child `max_calls` was 3 in S15 only, so that (b) reached the policy stage.

Teardown, every scenario: worker exited (code 0; 70 in S16), every port refused connections, no child process.

## 5. Timing (first scored run, seconds)

| # | Wall (start of topology to teardown checked) | `delegate()` | Verifier total | Verifier engine only |
|---|---|---|---|---|
| S1 | 0.553 | 0.082 | 0.014 | 0.002 |
| S2 | 0.533 | 0.024 | 0.015 | 0.004 |
| S3 | 0.556 | 0.052 | 0.016 | 0.003 |
| S4 | 0.557 | 0.055 | 0.015 | 0.003 |
| S5 | 0.555 | 0.053 | 0.014 | 0.003 |
| S6 | 0.499 | 0.050 | 0.014 | 0.003 |
| S7 | 0.552 | 0.049 | 0.014 | 0.003 |
| S8 | 0.405 | 0.009 | 0.012 | 0.002 |
| S9 | 0.552 | 0.056 | 0.013 | 0.002 |
| S10 | 0.549 | 0.048 | 0.014 | 0.003 |
| S11 | 0.553 | 0.054 | 0.013 | 0.002 |
| S12 | 0.556 | 0.054 | 0.013 | 0.002 |
| S13 | 0.558 | 0.054 | 0.014 | 0.003 |
| S14 | 0.556 | 0.053 | 0.013 | 0.002 |
| S15 | 0.563 | 0.054 | 0.013 | 0.002 |
| S16 | 1.367 | 0.833 | 0.032 | 0.006 |
| S17 | 3.491 | 3.031 | 0.030 | 0.005 |

Whole set 13.1 s. Verifier total = its `GetTask`, the grants read, the paginated decision-log read, and the engine
(which makes the ERP audit reads). Most of the wall time is starting Node and stopping the listeners.

## 6. What was real and what was harness

Real and unmodified: `services/authz` (AuthzServer), `services/sor_erp` (ErpServer) with
`services/erp_mcp` PepTokenValidator, the MCP enforcement point with Cedar and `policy/erp.cedar`, started through
`services/erp_mcp/testbed.py` in the harness process with the **real clock** (the testbed's default is a frozen
ManualClock); `agents/worker_ts` under Node 24 as a subprocess with its own fault flags; `agents/coordinator_py`
`Coordinator.delegate_sync` in process with its own fault flags; `verifier` (IntentRegistry, VerificationEngine,
HttpAuditSource against the ERP audit API, render_text); `aa_contracts.validate` on every report and evidence item.
MCP 2026-07-28 and A2A 1.0 (JSON-RPC) on the wire between the real SDKs.

Harness: the requester (intent, root grant), ERP fault switches via `ErpServer.set_faults`, the forwarding proxy
in S10 and S15 only, the verifier's collection of grants and decisions over HTTP with the verifier's credentials
(decision log read whole, page size 2, `complete` passed through; two pages in S4 and S15), and one adapter: the
verifier's own `GetTask` on the worker (F-01).

Not run: the split-process deployment (`python -m services.authz`, `-m services.sor_erp --validator …`,
`-m services.erp_mcp`), where the ERP process and the MCP process keep separate decision logs; the coordinator
CLI; the verifier CLI; the testbed's default ManualClock; `audit_malformed`, `slow_ms` and write faults.

## 7. Commands

```
.venv/bin/python harness/e2e/run_e2e.py                       # whole set, exit 1 on any mismatch
.venv/bin/python harness/e2e/run_e2e.py --scenario S1 S13
.venv/bin/python -m unittest harness/e2e/tests/test_e2e.py    # Ran 4 tests in 13.167s, OK
AA_E2E_SCENARIOS="S1 S4" .venv/bin/python -m unittest harness/e2e/tests/test_e2e.py
```
