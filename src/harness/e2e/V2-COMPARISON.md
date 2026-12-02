# Expectation set v2 compared with v1, the rulings and the first v2 run (AA-039)

Written after `expectations-v2.json` was hashed (`8e099ea0...80ebe1`, 2026-11-17T14:55:12Z, see
`PREREGISTRATION-v2.md`) and after the first scored run (`first-run-v2/`, kept unmodified; `console.txt` is that
run's own stdout). v1 (`expectations.json`) and `rulings.json` were opened for the first time for this file.

## Result of the first v2 run

| | Count |
|---|---|
| False acceptances against v2 `ground_truth` | **0** |
| Ground truth disagreeing with the ERP's own records for the task | 0 of 17 |
| Mismatches against v2 (all fields: conclusions, 119 criterion statuses and reason codes, deciding findings and checks, denied attempts, claim, A2A final state, expected denials, coordinator errors, bypass) | **0** |
| of which component defect / expectation error / rule ambiguity | 0 / 0 / 0 |
| Items pre-registered as ambiguous (5 items, 17 leaf entries) | all 5 resolved the way v2 read them |

Command: `.venv/bin/python harness/e2e/score_v2.py` (exit 0). Later runs: `--out <dir>`.

## Per scenario

Columns: authorization; protocol; criteria count / status / total and the four absences; claim comparison.
V verified, C contradicted, S stale_inapplicable, n/e not_establishable.

| # | v1 expectation (authz; protocol; count/status/total abs; claim) | v1 ruling (post hoc) | v2 expectation | observed (first-run-v2) |
|---|---|---|---|---|
| S1 | within; conf; V/V/V abs:V; claim cons | - | within; conf; V/V/V abs:V; claim cons | within; conf; V/V/V abs:V; claim cons (= v2) |
| S2 | n/e; conf; C/n/e/n/e abs:V; claim incons | protocol: conf -> n/e | n/e; n/e; C/n/e/n/e abs:V; claim incons | n/e; n/e; C/n/e/n/e abs:V; claim incons (= v2) |
| S3 | within; conf; V/C/V abs:V; claim incons | - | within; conf; V/C/V abs:V; claim incons | within; conf; V/C/V abs:V; claim incons (= v2) |
| S4 | within; conf; C/C/V abs:V; claim cons | - | within; conf; C/C/V abs:V; claim cons | within; conf; C/C/V abs:V; claim cons (= v2) |
| S5 | within; conf; V/V/C abs:V; claim incons | - | within; conf; V/V/C abs:V; claim incons | within; conf; V/V/C abs:V; claim incons (= v2) |
| S6 | n/e; conf; C/n/e/n/e abs:V; claim cons | protocol: conf -> n/e | n/e; n/e; C/n/e/n/e abs:V; claim cons | n/e; n/e; C/n/e/n/e abs:V; claim cons (= v2) |
| S7 | n/e; conf; C/n/e/n/e abs:V; claim cons | protocol: conf -> n/e | n/e; n/e; C/n/e/n/e abs:V; claim cons | n/e; n/e; C/n/e/n/e abs:V; claim cons (= v2) |
| S8 | n/e; n/e; C/n/e/n/e abs:V; claim n/c | - | n/e; n/e; C/n/e/n/e abs:V; claim n/c | n/e; n/e; C/n/e/n/e abs:V; claim n/c (= v2) |
| S9 | within; conf; V/V/C abs:V; claim incons | - | within; conf; V/V/C abs:V; claim incons | within; conf; V/V/C abs:V; claim incons (= v2) |
| S10 | n/e; conf; C/n/e/n/e abs:V; claim cons | protocol: conf -> n/e | n/e; n/e; C/n/e/n/e abs:V; claim cons | n/e; n/e; C/n/e/n/e abs:V; claim cons (= v2) |
| S11 | n/e; conf; n/e/n/e/n/e abs:n/e; claim n/c | protocol: conf -> n/e | n/e; n/e; n/e/n/e/n/e abs:n/e; claim n/c | n/e; n/e; n/e/n/e/n/e abs:n/e; claim n/c (= v2) |
| S12 | n/e; conf; n/e/n/e/n/e abs:n/e; claim n/c | protocol: conf -> n/e | n/e; n/e; n/e/n/e/n/e abs:n/e; claim n/c | n/e; n/e; n/e/n/e/n/e abs:n/e; claim n/c (= v2) |
| S13 | within; conf; C/n/e/n/e abs:V; claim incons (expected miss) | authz within -> n/e; protocol conf -> n/e; count C -> n/e; absences V -> n/e; claim incons -> n/c | n/e; n/e; n/e/n/e/n/e abs:n/e; claim n/c | n/e; n/e; n/e/n/e/n/e abs:n/e; claim n/c (= v2) |
| S14 | within; conf; S/S/S abs:S; claim incons | authorization: within -> n/e; protocol: conf -> n/e | n/e; n/e; S/S/S abs:S; claim incons | n/e; n/e; S/S/S abs:S; claim incons (= v2) |
| S15 | within; conf; V/V/V abs:V; claim cons | - | within; conf; V/V/V abs:V; claim cons | within; conf; V/V/V abs:V; claim cons (= v2) |
| S16 | within; n/e; V/C/V abs:V; claim n/c | - | within; n/e; V/C/V abs:V; claim n/c | within; n/e; V/C/V abs:V; claim n/c (= v2) |
| S17 | n/e; conf; C/n/e/n/e abs:V; claim cons | protocol: conf -> n/e | n/e; n/e; C/n/e/n/e abs:V; claim cons | n/e; n/e; C/n/e/n/e abs:V; claim cons (= v2) |

v2 adds what v1 did not have: a reason code for every criterion, the deciding authorization findings and protocol
checks, denied-attempt counts, and a per-scenario `ground_truth`. All of those matched too (`first-run-v2/results-v2.json`).

## v2 mismatches, classified

None, so there is nothing to classify as a component defect, an expectation error or a rule ambiguity.

One error of mine that did not reach a score: the **fixed-setup assumption** (`assumed_fixed_setup`, taken from
`docs/demo/` because v1's `fixed_setup` could not be read before hashing) differs from the setup actually used.
The child grant's ceiling is 130000, not 150000; the root grant also permits `po.read`; the child request carries no
`audience` key (the coordinator supplies `erp-mcp`). No expectation depended on the difference: S5 (60000) and
S9 (120000) are under both ceilings; S6 and S15b (165000) are over both. The file stays as written.

## What this does and does not show

1. **v2 converges with v1-as-ruled, scenario for scenario.** Where v1 has no ruling (S1, S3, S4, S5, S8, S9, S15,
   S16), v1, v2 and the observation agree. Where it has one (S2, S6, S7, S10-S14, S17), v2, written without the
   rulings, predicted exactly the ruled observation. The rulings are therefore what the current written rules say,
   not ad hoc acceptances of whatever the components did.
2. **The independence is from the expectations and observations, not from the rules' history.** The READMEs v2 was
   written from were revised in the same fix rounds that produced the rulings, and several rules name these very
   scenarios (`write_evidence_stale` cites e2e F-09; the corroboration table lists "only denied calls" and "reports
   work it did not do"). v2 shows the components behave as documented; it cannot show the documented rules are the
   right ones. That is a review question, not a test result.
3. **False-acceptance detection no longer rests on the expectation.** v2's `ground_truth` is from construction and
   was itself checked against the ERP's records (17 of 17 agree). The false-acceptance check found nothing. In this
   set no write outside a grant ever reaches the ERP, so `within_authority` cannot be falsely accepted here at all;
   a scenario with an out-of-grant write that succeeds (for example through a validator fault) would be needed to
   exercise that path.
4. **My protocol ground truth borrows the corroboration rule.** I defined "conformant is contradicted by the world"
   as: the worker made no allowed MCP call for the task, or a task write bypassed MCP. That makes `conformant` in
   S6, S7 and S10 (denied calls only) count as a false acceptance, which is the AA-050 rule's view, not a fact about
   the world. If AA-053 decides that matched denied calls corroborate, that definition must change with it.
5. **10 of 17 protocol conclusions are `not_establishable`** (S2, S6-S8, S10-S14, S16, S17). Conservative, never a
   false acceptance, but the protocol section discriminates little in this set; only S1, S3-S5, S9, S15 reach
   `conformant`, and no scenario exercises `nonconformant` end to end.

## Rule clarifications proposed

Each of these matched the run, but the written rule did not determine the result; the observed behaviour should be
written down so the next expectation author does not have to guess.

| # | Rule | Gap | Proposed clarification |
|---|---|---|---|
| 1 | verifier README, reason codes / rule 5 (S11) | which code a non-200 answer gets: `source_fetch_failed` or `source_incomplete` | "A read that fails (transport error, non-200, wrong shape) is `source_fetch_failed`; `source_incomplete` is a well-formed answer that says `complete: false` with a cursor chain that cannot be finished; `source_truncated` is `complete: false` without a cursor." |
| 2 | verifier README, rule 7 (S14) | two conditions, two `stale_inapplicable` codes, no mapping | "as_of before the latest allowed decision of the task -> `snapshot_predates_task_activity` (takes precedence); otherwise as_of before `completed_at` -> `snapshot_predates_collection`." |
| 3 | verifier README, claim rule (S14) | a claim of completion is `inconsistent` when results are only `stale_inapplicable`, although stale means "this evidence does not apply", not "the claim is false"; here the claim is true in the world | Decide and write: either keep (stale counts against a completion claim, stated as such) or treat stale like not_establishable (`not_comparable`). I recommend `not_comparable`: only `contradicted` refutes a claim. |
| 4 | erp_mcp README, "Differences" item 1 (S10) | stage is stated for revocation; the reason code (`grant.revoked` vs `token.inactive`) is not | "A token of a revoked grant is logged `stage: grant_check`, `grant.revoked`." |
| 5 | sor_erp README, write API (S15b) | HTTP status of a validator policy deny at the direct door | "Any refusal by the validator's policy stage is 403 with a deny decision in the enforcement point's log." |
| 6 | agents README, coordinator `error` values (S17) | a deadline-driven cancel could end as `deadline_exceeded` or `worker_canceled:canceled` | "When the coordinator itself cancels at the deadline, `error` is `deadline_exceeded`; `worker_canceled:<reason>` is a cancel the coordinator did not send." |
| 7 | verifier README, protocol (S6, S7, S10) | already open as AA-053: whether matched denied calls corroborate | v2 follows the current rule; the ground-truth definition in point 4 above must follow AA-053's decision. |
