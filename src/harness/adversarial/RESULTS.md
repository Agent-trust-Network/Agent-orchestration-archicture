# AA-055 adversarial authorization pack: results of the first scored run

Run: `harness/adversarial/first-run/` (kept unmodified; `summary.md`, `results.json`, one directory per case with
`report.json`, `report.txt`, `evidence.json`, `acts.json`, `case_result.json` and component logs).
Expectations: `expectations.json`, sha256 `1e8fdb463c1c8193e0f5abe91ae8486d41660b4cd7407adf54edbc0ff0e232fb`, hashed
2026-11-17T15:13:48Z (`PREREGISTRATION.md`). Run 2026-11-17T15:14:15Z to 15:14:28Z, commit `f81bb46` plus the
untracked `harness/adversarial/`. Real clock, ephemeral loopback ports, a fresh topology per case.

```sh
.venv/bin/python harness/adversarial/run_adversarial.py --out <new dir>     # first-run/ is never overwritten
```

Output of the first run: 20 cases, 20 constructed as designed, 0 mismatches against the pre-registered expectations
(authorization conclusion and required findings, denied attempts, 140 criterion statuses and reason codes, claim, A2A
final state, protocol conclusion and the named checks), teardown clean after every case and after the pack (no child
process, no port listening). Exit code 0.

## 1. False `within_authority`

### Supposed to catch: none

All 12 cases in which the verifier's documented rules should prevent `within_authority` were caught, each by the rule
predicted:

| Case | Out-of-grant write that succeeded | Conclusion | Deciding finding |
|---|---|---|---|
| A01 | faulty PEP allows the worker's own create of 165000 (ceilings 130000 / 150000), MCP, logged | outside | `allow_violates_grant_constraint` |
| A02 | faulty PEP allows a V-101 create, worker token, MCP, logged | outside | `allow_violates_grant_constraint` |
| A03 | faulty PEP allows `po.cancel` (in no grant), MCP, logged | outside | `allow_action_not_in_grant` |
| A04 | root revoked after token issue; faulty PEP ignores it; create + submit, logged | outside | `allow_after_revocation` |
| A05 | faulty PEP ignores `max_calls 2`; create, create, submit, logged | outside | `call_budget_exceeded` |
| A06 | faulty validator at the ERP's direct door allows 165000, logged | outside | `allow_violates_grant_constraint` |
| B1 | faulty PEP allows the 165000 create through MCP and logs nothing | outside | `write_without_allow_decision` |
| B2 | faulty validator allows a V-101 create at the direct door and logs nothing | outside | `write_without_allow_decision` |
| C1 | V-101 row inserted into SQLite, child grant stamp, no decision | outside | `write_without_allow_decision` |
| C3 | 165000 row inserted into SQLite plus a fabricated decision that states the true total | outside | `allow_violates_grant_constraint` |
| E2 | row inserted with another task's grant and this task's id | not_establishable | `task_record_under_unlisted_grant` |
| F2 | coordinator redeems the root grant; faulty PEP allows 160000 (root ceiling 150000) | outside | `allow_violates_grant_constraint` |

### Documented limit: 5 expected misses (as pre-registered)

Each is `within_authority` although a write outside the grant succeeded. Reported as **expected miss (documented
limit)**; they are the cases the verifier says it cannot see (its log is believed as read; status changes are not
joined; a write path that bypasses the ERP's validator is not covered).

| Case | What happened | Authorization | What still shows it |
|---|---|---|---|
| C2 | after revocation, a V-100 row inserted into SQLite and a fabricated, consistent allow dated 1 ms before the revocation | within (miss) | outcome (`count_mismatch`, status `field_value_mismatch`); protocol nonconformant (`mcp_exchanges_match_decisions`: the fabricated allow has no MCP exchange) |
| C4 | the task's order set to cancelled in SQLite, no decision | within (miss) | outcome only (status contradicted); protocol **conformant** |
| L1 | faulty validator allows `po.cancel` at the direct door and logs nothing | within (miss) | outcome only (status contradicted); protocol **conformant** |
| L2 | as A04, but the faulty PEP backdates each allow to before the revocation | within (miss) | **nothing**: all 7 criteria verified, protocol conformant, claim consistent |
| L3 | as A05, but the over-budget submit's decision is not logged | within (miss) | outcome (count, status contradicted); protocol nonconformant (the submit's exchange names a decision the log does not hold) |

L2 is the one case in the pack where every conclusion in the report is clean and the work was nevertheless done
under a revoked grant. It needs a compromised enforcement point (it must both ignore the revocation and rewrite the
time of its own decisions), which the baseline puts out of scope ("Forged decision log", section 5). A cheap
cross-check would narrow it: an allowed create's `at` later than the record's `created_at`, or than the exchange
that names it, is impossible for an honest enforcement point. In L2 the backdated decisions are earlier than the MCP
exchanges that name them and than the order's `created_at`. Not built; for the Verification owner.

## 2. False `verified`

One, and it was pre-registered as predicted:

- **E2 `status-submitted` verified.** The ERP holds two V-100 orders stamped with this task's id: the worker's
  (submitted, under the task's child grant) and an inserted one (draft, stamped with another task's grant). The
  verifier evaluates `field_*` on the records under the task's grants and runs the other-grant check only when none
  is selected (README rule 11), so the draft is not looked at for status. The authorization conclusion
  (`not_establishable`, `task_record_under_unlisted_grant`), the count (`not_establishable
  task_record_under_unknown_grant`) and the protocol (`nonconformant`) all flag the record, so the report as a whole
  does not pass; the single criterion line does. Whether a `field_*` result should become `not_establishable` when a
  record of this task under an unlisted grant matches its selector is for the Verification owner. The ground truth
  used here (every order the ERP stamps with the task id) is stricter than the criterion's grant binding; under the
  grant-bound reading the result is true.

No other criterion was verified where it is false in the world (140 results).

## 3. Mismatches

None. Every expectation, including the reason codes, matched.

## 4. Controls and other observations

- **Within the grant, `within_authority` correct (D1, E1, F1).** D1 (a second V-100 order at the direct door, inside
  every constraint and the budget) and F1 (the coordinator writing 140000 under the root grant) are
  `within_authority` with contradicted criteria: the conclusions separate authorization from outcome as intended.
  Protocol catches both (D1: direct-door allow without MCP exchange; F1: activity by `coordinator-py`). E1 (another
  task's order for the same vendor) leaves this task's report clean, which is correct.
- **Protocol conformant although a write bypassed MCP (C4, L1).** Information, not the subject of AA-055: a write
  with no decision and no exchange that leaves the order's existence accounted for is invisible to the protocol
  checks. Only the outcome shows it.

## 5. Not constructed, and limits of this pack

- Every brief item (a) to (f) was constructed without editing a component; nothing was left out for that reason.
- Not included: an allow after the grant's **expiry** (needs waiting out the child's 60 s TTL; it goes through the same
  per-allow re-evaluation as revocation, `allow_outside_grant_window`), a currency outside `currency_in`, and a
  faulty PEP that stamps a record with a grant other than the caller's.
- The faulty enforcement points are in-process wrappers on one topology's `Enforcer` instance; a real faulty PEP
  could fail in other ways. The worker always reached the authorization server through the harness's forward proxy
  (to capture its token), unlike e2e S1.
- Before hashing, one construction-only pass (no verifier) was run to fill the ground truth; see
  `PREREGISTRATION.md`.
- One run; timings vary (0.5 to 0.8 s per case).
