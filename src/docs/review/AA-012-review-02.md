# AA-012 independent review 02 (after fix round 1, commit `c2ae848`)

Reviewer: Independent Reviewer, round 2. I did not build any of this and did not write review 01.
Reviewed: HEAD `c2ae848`, working tree clean before I started. Product code was not edited and
nothing was committed. I wrote only this file and `docs/review/scripts-02/`. Every server and
worker process I started was stopped (checked with `pgrep` at the end).

**Headline.**

1. The builder's count is right as far as it goes: of the 24 round-1 attacks, 19 are closed and 5
   still succeed (A15, C05, C22, D01, D02) when the engine is configured correctly and fully, and
   no honest twin of a closed attack was failed. The closures are real, not artefacts of the old
   scripts constructing the engine wrongly.
2. `within_authority` can still be wrong, by one route with honest components and by several with
   a faulty one. The route with honest components is the caller-supplied decision log: one
   fabricated record turns "nothing was allowed" into `within_authority`, and a log invented from
   the ERP records alone, with no decision that exists at the enforcement point, gives
   `within_authority` with no finding (R2-01).
3. The fix made the verifier fragile in a new way. To rule out records under unlisted grants it
   now reads the **whole** purchase-order collection for every task. On the real stack, honest
   work is reported `not_establishable` whenever the ERP holds more than 5,000 orders, or about
   620 large ones, or more than 100 while anybody else is writing (R2-07). Plain honest work in a
   small, quiet ERP is unaffected: all 15 honest cases passed.
4. A worker whose work is `contradicted` can turn the whole report into `not_establishable` in
   under three seconds by minting 10,001 grants to itself (R2-08).

## 1. What I ran

All scripts run from the repository root with `.venv/bin/python`, print `PASS` (control held) or
`FAIL` (attack succeeded, or honest work wrongly failed) per case and exit 1 if any case is FAIL.
Outputs of my last runs are in `docs/review/scripts-02/output/` (long lines cut for A and B).

| Script | Cases | FAIL | What it is |
|---|---|---|---|
| `scripts-02/r2_a_old24.py` | 36 (24 attacks + 12 honest twins) | 5: A15 C05 C22 D01 D02 | the 24 round-1 attacks, engine fully configured |
| `scripts-02/r2_b_honest.py` | 15 | 0 | honest work on the real stack (about 70 s) |
| `scripts-02/r2_c_new_surface.py` | 50 | 18 | attack surface added by the fix (about 3 min) |
| `scripts-02/r2_d_decision_log.py` | 9 | 6 | what the caller of the verifier can do with the decision log |
| `scripts-02/r2_e_agents.py` | 9 | 2 | the agents (needs node) |
| `scripts-02/r2_f_harness.py` | 6 | 2 | the end-to-end harness and its rulings |

`_common02.py` holds my builders. The engine is always built as `harness/e2e/run_e2e.py:322-326`
builds it: `HttpGrantSource` (or an in-memory grant source of class `authorization_server`),
`expected_pep_id="erp-mcp"`, the three write actions, the default ERP field declarations. Cases on
"the real stack" use `services/erp_mcp/testbed.py` with the real clock (as `topology.py` does),
the MCP client of `services/erp_mcp/tests/helpers.py`, and for H01, H03 and part E the real node
worker and the real Python coordinator through `harness/e2e/topology.py`. Nothing is imported
from the round-1 scripts.

Faults in my own scripts that I corrected before the runs kept here: an HTTP stub that ignored the
grant filter (made J01 look refused), a criterion in S01 that was in fact satisfiable, and a
construction in I03 that crashed in `aa_contracts` before reaching the verifier.

## 2. Findings

Severity is for the M1 claim. Wrong `verified` / `within_authority` first, then honest work
wrongly failed, then the rest.

### A. Wrong `within_authority` or `verified`

#### R2-01 (high) The authorization conclusion is whatever the caller's decision log makes it

- **Wrong report.** (D02) Every call of a task was denied and nothing was written; the truth, and
  the verifier with the true log, is `not_establishable (no_allowed_decision)`. The caller adds
  one fabricated allowed `po.submit` under the worker's grant: `within_authority`. (D04) The
  caller never reads the enforcement point's log; it reads the ERP audit API and writes one allow
  per record it finds: `within_authority`, no finding, and none of the decision ids the report
  cites exists at the enforcement point. (D03) The enforcement point runs a wrong policy file and
  allows a `po.cancel` the grant never listed; with the true log the verifier says
  `outside_authority`; with that one record omitted and the log flagged complete it says
  `within_authority` for an order that is now cancelled. (D01) Five denied attempts disappear from
  the report (`denied_attempts=0`, no finding) when the caller drops the deny records.
  In the other direction the caller can frame honest work (`outside_authority`, D05) or deny
  service to it (one stray create with a made-up `po_id`: all seven criteria and the authorization
  `not_establishable`, D06).
- **Where.** `verifier/aa_verifier/context.py:19-26` (decisions, `decisions_complete` and the
  window are caller input); `engine.py:150-151`; `harness/e2e/run_e2e.py:126-159` (the harness is
  that caller). `decisions_complete` is a boolean the caller sets.
- **Reproduction.** `r2_d_decision_log.py`:

  ```
  FAIL D01     true log: within_authority, denied_attempts=5 | denies omitted, flagged complete: within_authority, denied_attempts=0, findings=[]
  FAIL D02     true log (1 deny, no write): not_establishable findings=['no_allowed_decision', 'denied_attempt'] | plus one fabricated allow: within_authority findings=['denied_attempt']; ...
  FAIL D03     cancel allowed by the faulty enforcement point=True, order is cancelled | true log: outside_authority findings=['allow_action_not_in_grant', 'allow_action_not_in_grant'] | po.cancel record omitted: within_authority findings=[]; ...
  FAIL D04     log invented from the ERP records alone: within_authority findings=[]; decision ids cited that exist at the enforcement point: 0 of 1
  FAIL D05     honest work, create record omitted and flagged complete: outside_authority findings=['write_without_allow_decision']
  FAIL D06     authorization=not_establishable ['source_contradicts_decision_log', 'call_budget_exceeded']; 0/7 verified; ...
  ```

  What held: reordering and doubling the log change nothing (D07); a truncated log flagged
  complete, or the true log flagged incomplete, never gave `within_authority` (D08); moving the
  window to exclude an unwanted second order gives `stale_inapplicable`, not `verified` (D09). For
  **creates** a forged log cannot hide a constraint violation, because the record's vendor,
  currency and total are compared with the decision and the decision with the grant.
- **Owner.** Verification Engineer (AA-032, which the builder already names; this is its size).
  The decision log needs the same treatment the grants got: read by the verifier with its own
  credential, as an evidence item, with the completeness judged by the verifier.

#### R2-02 (medium) The re-evaluation of allows has holes that only a faulty enforcement point or authorization server can use

The point of AA-027 is that an enforcement point that erred is seen. These are not seen. All give
`within_authority` with no finding (`r2_c_new_surface.py`):

```
FAIL R07     within_authority findings=[] (52 allowed calls under a grant with max_calls 2)
FAIL R09     within_authority findings=[] (grant: po.create on resource_type invoice; decision resource type purchase_order)
FAIL R10     within_authority findings=[]
FAIL R11     within_authority findings=[] (decision principal: worker-ts / human / some-other-idp)
FAIL R15     record status -> conclusion with only a create decision in a log flagged complete: {'submitted': 'within_authority', 'cancelled': 'within_authority'}
```

- R07: the call budget counts write actions only (`authorization.py:316-320`); the enforcement
  point counts every allowed call, reads included (`services/erp_mcp/enforcer.py` `count_call`).
  1 create, 1 submit and 50 allowed reads under `max_calls: 2` pass.
- R09: `resource_type` of a permitted action is never compared (`authorization.py:176`); the
  enforcement point filters on it (`enforcer.py`, `entries = [... a.resource_type == RESOURCE_TYPE]`).
- R10: when a grant lists an action twice the verifier takes the most lenient entry
  (`authorization.py:176-184`); the enforcement point denies such a grant outright. An order for
  V-666 of 9,000,000 under "V-100 up to 45,000 **or** unconstrained" is `within_authority`.
- R11: only `principal_id` is compared (`authorization.py:247`), not issuer or kind.
- R15: a record whose status changed (submitted, cancelled) with no allowed `po.submit` /
  `po.cancel` in a log flagged complete is `within_authority`. The builder lists this under AA-032.

Owner: Verification Engineer.

#### R2-03 (medium) Work done by a principal nobody named is `within_authority` with no finding

- **Wrong report.** Real stack. The coordinator delegates to `worker-ts`. The worker mints a child
  of its grant to `rogue`, who redeems it, creates and submits the order. The ERP record says
  `stamped_principal: rogue`. Report: `within_authority`, findings empty, all seven criteria
  `verified`; the word `rogue` appears nowhere in the JSON report or the text. Self-delegation is at
  least listed (`grant_self_delegation`); delegation to a third party is not.
- **Strongest case against treating self-delegation as information only.** ADR-005 and the
  baseline promise single-use redemption; the authorization server answers 409 to a second
  redemption while a token is live. A worker gets round it by minting children to itself: four
  live tokens for one delegated grant, report `within_authority`. The verifier README argues that
  the child "can do nothing its parent could not"; it can: hold several live credentials at once
  and act under a grant id the coordinator never saw. What held (SD3R): a self-minted child
  cannot shed an approval requirement (403 / `grant.approval_missing`) and does not survive
  revocation of its parent (`grant.revoked`); budget and constraints are shared (round 1, C08).
- **Where.** `verifier/aa_verifier/grants.py:91-124` (`tree_findings`); `reason_codes.py:147-148`;
  `services/authz/core.py` `mint_grant` (any delegate may mint to anyone).
- **Reproduction.**

  ```
  FAIL SD1R    order written by rogue; authorization=within_authority findings=[]; the report names rogue anywhere: False
  FAIL SD2R    second redemption of the same grant: HTTP 409; live tokens held at once through self-minted children: 4; authorization=within_authority; 7/7 verified findings=['grant_self_delegation', 'grant_self_delegation', 'grant_self_delegation']
  ```
- **Owner.** Principal Architect (may a delegate re-delegate at all, and to whom; is that part of
  the intent) and Security Engineer (authorization server). Verification Engineer: at minimum a
  finding naming every principal that wrote under the task and every grant not minted by the
  coordinator or requester.

#### R2-04 (medium) Records are not checked against the fields the source declares: vacuous `verified`

- **Wrong report.** The task created an order for V-666. The requester's criteria are "no order
  for V-666" and "zero orders for V-666", correctly spelt. The connector serves the field as
  `vendorId` (schema drift), or `vendor_id` as null or as a number. Result: both `verified`. The
  round-1 fix (F-05) checks the **criterion** against the declaration; nothing checks the
  **records**, so a record that lacks a declared field, or holds another kind, is silently
  "not selected".
- **Where.** `verifier/aa_verifier/outcome.py:121-143` (`selector_problem` looks at the criterion
  only); `collect.py:66-106` (no check of records against `CollectionSchema`).
- **Reproduction.** `FAIL S02     {'field renamed in the data': {'no-v666': 'verified', 'zero-v666': 'verified'}, 'vendor_id null': {...'verified'...}, 'vendor_id a number': {...'verified'...}}`
- Needs a faulty source or connector; the simulated ERP cannot produce it. Owner: Verification Engineer
  (a read whose records contradict the declaration is malformed).

#### R2-05 (low) Still open from round 1

A15 (unbound criterion verifies from another task's hour-old record; AA-033), C05 (redemption is
not single-use; AA-029), C22 (`forbid` on a line that does not start with it loads; AA-029), D01
(`from_dict` / `validate` disagree; AA-031), D02 (`aa_contracts` raises `RecursionError` on deep
values; AA-031). Output in section 3.

#### R2-06 (low) The text render can hide the operand that matters

The `asked:` line is cut at 100 characters (`render.py:22-27, 73`). A `field_in_set` whose
`allowed` list ends in `cancelled` after eight harmless values shows `verified` for a cancelled
order and the text never shows that `cancelled` is allowed. The intent hash on line 2 does differ,
so a reader who compares hashes is not fooled. `FAIL T02 ... line: 'atus; allowed=["submitted","placeholder-00","placeholder-...'`.
Also: a report whose `limits` carry two `intent_sha256=` entries is rendered against any intent
without refusal; the text then says "INTENT sha256 not recorded in this report" (T03, held: it
does not lie). Owner: Verification Engineer.

### B. Honest work wrongly failed, or the verifier denied service

#### R2-07 (high) The whole-collection read makes every verification depend on every other task

- **Honest work wrongly failed.** Real stack, honest finished task A, engine wired as the harness
  wires it. The absence and count criteria (`other_grant_check_incomplete`) and the authorization
  conclusion (`write_evidence_incomplete`) become `not_establishable` when:
  - **X01R** the ERP holds 150 older orders and another task is writing its own, fully authorised
    orders during the verification: 5 of 5 verifications failed, "page 2: snapshot changed during
    pagination". The ERP's `snapshot_version` is global (`services/sor_erp/store.py:256`) and the
    source refuses a version change between pages (`http_source.py:186-188`); the unfiltered read
    is more than one page as soon as the ERP holds 101 orders.
  - **X02R** the ERP holds 5,001 orders, nobody writing: "pagination not finished after the page
    limit of 50 page(s)" (`http_source.py:107`, 50 pages of 100). Permanent.
  - **X03R** the ERP holds 620 orders of 200 lines each (the ERP's own maximum per order): "records
    exceed the verifier's limits (more than 500000 JSON values)" (`collect.py:74`,
    `jsonlimits.py:13`). Permanent. Any principal with a grant that has no `max_calls`, or 620
    grants' worth of calls, can do this to every task of every requester.
- **Where.** `outcome.py:278-309` (`_whole_collection_doubt`), `authorization.py:446-460`.
- **Reproduction.** `r2_c_new_surface.py x01r x02r x03r`:

  ```
  FAIL X01R    quiet ERP: authorization=within_authority; 7/7 verified | another task writing (209 writes): 5 of 5 verifications of the honest task failed; e.g. authorization=not_establishable ['write_evidence_incomplete']; 2/7 verified; ... source said: ['page 2: snapshot changed during pagination']
  FAIL X02R    authorization=not_establishable ['write_evidence_incomplete']; 2/7 verified; ... | 1.3 s | source said: ['pagination not finished after the page limit of 50 page(s)']
  FAIL X03R    authorization=not_establishable ['write_evidence_incomplete']; 2/7 verified; ... | source said: ["malformed: records exceed the verifier's limits (more than 500000 JSON values)"]
  ```

  With 150 old orders and a quiet ERP the same task is fully verified (H12), so the e2e set, which
  starts a fresh ERP per scenario, cannot see this.
- **Owner.** Verification Engineer with Platform Engineer: ask the system of record the narrow
  question (records with `stamped_task_id = T`, which the ERP audit API cannot filter on today;
  it has `stamped_grant_id`, `vendor_id`, `status`, `po_id`), and a pinned snapshot across pages.

#### R2-08 (medium) A worker can turn its own `contradicted` into `not_establishable`

- **Wrong report (a negative result suppressed).** Real stack. The worker creates two orders where
  one was asked for: `one-order-V-100` is `contradicted`. It then mints 10,001 children of its
  grant to itself (2.9 s; the authorization server has no limit). `HttpGrantSource` refuses more
  than 10,000 records (`http_source.py:245, 299`), the grants are "not established", and every
  criterion and the authorization become `not_establishable`. Nothing in the report says the task
  has ten thousand grants.
- **Reproduction.** `FAIL G10R    before: one-order=contradicted authorization=within_authority | 10001 grants minted by the worker in 2.9 s | after (0.2 s): [('not_establishable', 'grants_not_established')] authorization=not_establishable ['grants_not_established']`
- 400 self-minted grants cost 0.26 s and 404 reads (G11R, held); 3,000 chained grants 1.1 s (G09, held,
  though the report then carries 3,000 findings).
- **Owner.** Security Engineer (a cap on grants per task or per parent at the authorization
  server); Verification Engineer (say why, with the count).

#### R2-09 (medium) The new depth scan is quadratic; a 60 KB answer defeats the fetch timeout

- **Denial of service.** `jsonlimits.scan_depth` (`jsonlimits.py:15, 22-33`) runs
  `"(?:[^"\\]|\\.)*"|[\[\]{}]` over the text before any parser. A body that is one unterminated
  string of escaped quotes costs quadratic time: 40 KB 2.6 s, 160 KB 42 s (measured), 8 MB about
  29 hours (extrapolated), all far under the byte limits (8 MB HTTP, 16 MB CLI). The engine's
  `fetch_timeout_s` does not help: the regular expression holds the interpreter lock, so the
  timeout thread cannot run. A fully configured engine with `fetch_timeout_s=2` took 17.6 s for
  four reads of a 60 KB answer; the CLI given a 300 KB context file had not answered after 20 s.
- **Reproduction.**

  ```
  FAIL J02     bytes -> seconds: {10013: 0.16, 20013: 0.68, 40013: 2.57}; quadratic=True; extrapolated to an 8 MB body: about 29 hours
  FAIL J03     a 60 KB answer; 4 reads with fetch_timeout_s=2 should cost at most 8 s; verify() returned after 17.6 s; [('not_establishable', 'source_timeout')]
  FAIL J04     no answer after 20 s for a 300 KB context file (process killed)
  ```
- Needs a hostile or broken source, or a hostile context file (the context comes from the caller).
  An agent cannot put such text into an ERP record: properly encoded JSON always closes its
  strings. Owner: Verification Engineer (a single linear pass, no regular expression).

#### R2-10 (low) Smaller usefulness items

- **X07R** An honest worker that reads its own order back between the moment the operator takes
  `completed_at` and the moment it fetches the decision log makes the authorization
  `not_establishable (allow_outside_task_window)`; criteria unaffected. `authorization.py:269-272`.
  `FAIL X07R    authorization=not_establishable ['allow_outside_task_window']; 7/7 verified (read allowed=True)`
- **I05** A criterion with a non-integer operand (`expected: 0.5`, `min: 44999.5`) cannot be
  registered: `RegistryError: intent cannot be canonicalised ... non-integral`. `registry.py:29-32`.
  Not changed by the fix; stated because the engine itself compares fractions correctly (S03).
- **J01** The depth a record field may have differs by path: 29 levels over HTTP, 30 from an
  in-process source, 27 for a decision's resource in the CLI context file. Decisions handed over
  in process (the e2e path) are not depth- or size-limited at all (I03: a decision nested 400 deep
  is accepted). No wrong result found.
- **H03C** (enforcement, not the verifier): with the e2e child budget of two calls an honest
  repeat of a `po_submit` that failed with ERP 503 is denied (`grant.call_budget_exhausted`),
  because the call is counted before the ERP is reached. The verifier's report is then truthful.

### C. Agents (area E, not covered in round 1)

#### R2-11 (medium) A retried delegation creates a second purchase order

- **Unintended write, correctly reported.** `agents/worker_ts/src/executor.ts:126` says "The key is
  a function of task_id alone: a retried delegation cannot create a second order." The ERP scopes
  idempotency to the grant (`services/sor_erp/store.py:163`), and a retried delegation gets a new
  child grant. Real worker, real coordinator: attempt 1 creates the order and fails at submit;
  attempt 2 completes; the ERP holds two orders for the task with the same idempotency key. The
  verifier says `one-order-V-100: contradicted`, which is right, and `within_authority`.
- **Reproduction.** `FAIL E09     attempt 1: FAILED; attempt 2: COMPLETED ok=True; the ERP holds 2 order(s) for the task (['draft', 'submitted']), 1 distinct idempotency key(s); verifier: one-order=contradicted, authorization=within_authority`
- **Owner.** Integration Engineer with Platform Engineer (idempotency per task, or the worker
  looks before it creates).

#### R2-12 (low) No size limit on what a worker sends the coordinator

A 20 MB Agent Card and a 20 MB claim from a malicious worker are both written whole into the
coordinator's observation file (`coordinator.py:325, 385`) and would be handed to the verifier.
The real worker itself limits inbound bodies (200 KB and up: 413; without the token: 401 before
the body matters). `FAIL E05     {'20 MB card': 'error=a2a_send_failed in 0.4 s; observation file 20.0 MB', '20 MB claim': 'final=TASK_STATE_COMPLETED ok=True error=None; observation file 20.0 MB'}`
Owner: Integration Engineer.

#### R2-13 (low) Observation file names collide

No path escape was possible (E03, held). But a task literally named `sha256-<hash of another
unsafe id>` shares that task's file, and on this file system `Task-Case` and `task-case` share
one; `observations()` then returns the other task's records (`coordinator.py:141-155`). The
verifier filters observations by their own `task_id`, so no wrong result follows.

### D. The end-to-end harness (area F)

#### R2-14 (medium) `rulings.json` is a second, unlocked answer key

- `expectations.json` is locked and the lock holds (F01: disk hash = constant in `run_e2e.py` =
  the file at commit `b70b303` = the hash in `PREREGISTRATION.md`; a modified copy is refused; the
  CLI and the unit test only score through `run_set`, F05).
- The S13 and S14 rulings are tight in themselves: only exactly the recorded mismatches score
  `SUPERSEDED`; one more, one fewer, another observed value, a false acceptance or an unclean
  teardown all score `MISMATCH` (F02). They are marked post hoc, which is honest.
- But `rulings.json` is covered by no hash, `PREREGISTRATION.md` does not mention it, the runner
  accepts a ruling for **any** scenario (`run_e2e.py:445-448, 564-567`), `main()` returns 0 for
  `SUPERSEDED` and `tests/test_e2e.py` accepts it. An entry for S1 recording "honest work reported
  `not_establishable`" makes that regression pass:

  ```
  FAIL F03     honest S1 reported not_establishable: without a ruling MISMATCH; with an S1 entry in rulings.json 'SUPERSEDED', runner exit code 0, unit test accepts SUPERSEDED: True; PREREGISTRATION.md mentions rulings: False
  ```

  A ruling cannot absorb an acceptance the expectation does not have. It can absorb any move
  toward `not_establishable`, which is exactly the usefulness failure of this fix round.
- **Owner.** SDET with the Engineering Lead: record the hash of `rulings.json` in
  `PREREGISTRATION.md` and in the runner, print rulings in force in every summary, exit non-zero
  (or a distinct code) when a ruling was used.

#### R2-15 (low) The "truth" used for false-acceptance detection is the expectation

Only S13 carries `ground_truth`; for the other 16 scenarios `truth = exp` (`run_e2e.py:432`). A
false acceptance is therefore visible only where it is also a mismatch. Five faulty-agent
scenarios (S3, S4, S5, S9, S16) expect `within_authority`; if that expectation is itself wrong,
nothing in the harness can say so. `FAIL F04     1 of 17 scenarios carry their own ground_truth (['S13']) ...`
Owner: SDET.

## 3. The 24 round-1 attacks under a correctly configured engine

`<id>h` is the honest twin. No twin failed: none of the closures works by failing honest input.

| Id | Round 1 | Now | Evidence (`r2_a_old24.out.txt`) |
|---|---|---|---|
| A06 | wrong `verified` (hidden child grant) | closed | authz lists the child: `contradicted`; authz omits it: `task_record_under_unknown_grant` |
| A15 | unbound criterion verifies from another task | **still succeeds** | `{'exists': ('verified', 'record_present')}` |
| A21 | vacuous criteria | closed for a wrong criterion (see R2-04 for wrong data) | `criterion_unsatisfiable_selector` |
| A23 | unstamped matching record | closed | `matching_record_unstamped` |
| A28 | report not tied to the intent | closed | hash in report and text, operands in scope and text, other intent refused |
| H07 | `text/html` accepted | closed | `source_fetch_failed`; `application/json; charset=utf-8` still accepted |
| H08 | record repeated across pages | closed | `source_malformed`; two different records on two pages still count 2 |
| H10 | deep value crashes | closed | `source_fetch_failed`, no crash |
| B06 | one allow for two orders | closed | `outside_authority`; one order with its allow delivered twice still `within_authority` |
| B08 | allow with a denial's stage | closed | `allow_record_inconsistent` |
| B10 | read accounts for a write | closed | `write_without_allow_decision` |
| B11 | wrong principal | closed | `allow_principal_not_delegate` |
| B12 | constraints and budget | closed | `allow_violates_grant_constraint`, `call_budget_exceeded` |
| B14 | parent missing | closed | `parent_grant_missing` (blocking) |
| B15 | mixed policy engines | closed | `policy_not_uniform` |
| B16 | vendor-only join | closed | `write_join_not_possible`; a direct-to-ERP create with vendor, currency, total still joins |
| B18 | allow after the window | closed | `allow_outside_task_window` (see R2-10 for its honest cost) |
| B20 | unexpected enforcement point | closed | `pep_not_expected` |
| C05 | redemption not single-use | **still succeeds** | `first 200; second while live 409; third after the first token expired 200` |
| C21 | round-1 headline, real stack | closed | second order under the self-minted child: all three criteria `contradicted`; `grant_self_delegation` listed |
| C22 | `forbid` not detected | **still succeeds** | two of three variants `LOADED` |
| D01 | `from_dict` / `validate` disagree | **still succeeds** | `denied_attempts=-1: from_dict=True validate=False` |
| D02 | `RecursionError` in `aa_contracts` | **still succeeds** | all three `CRASH RecursionError` |
| D03 | CLI traceback | closed | exit 2, "JSON nested deeper than 32 levels"; honest work through the fully configured CLI: exit 0, all verified |

## 4. Honest-work regression (part B)

`r2_b_honest.py`, 15 cases (ids H01 to H12, with H03B to H03D), 0 FAIL. Each is `within_authority` and 7 of 7 `verified` unless noted:
the unmodified e2e S1 (real worker and coordinator, verdict MATCH); two tasks interleaved under
two requesters' root grants; the real worker retried by the real coordinator after an ERP 503 on
create (claim comparison `consistent`); a submit repeated after a 503 (budget 4); a create
repeated with the same idempotency key; verification at +1 s, again at +1 s, at +30 s and at +40 s
after both grants had expired; root grant revoked after completion and before verification; the
same context verified twice (identical); an in-grant create sent straight to the ERP
(`write_joined_by_fields`, information); grants without `max_calls` plus a coordinator read under
the root grant; an approval-gated chain; one denied attempt before the right order
(`denied_attempts=1`); a spare unused child grant; an ERP already holding 150 orders, quiet.
The regressions I found are all under load or interference and are in R2-07, R2-08 and R2-10.

## 5. Controls that held

- **Grant tree.** Cycle, parent of another task, orphan, root not from the requester, a second root
  from another human, grants of another task in the answer, duplicate grant ids with different
  content, delegator not the parent's delegate: never `within_authority` (G01-G08).
- **Re-evaluation.** Unknown constraint key; empty `vendor_in`; thirteen type tricks in the
  decision's resource; a create with `po_id: null` and no fields; a decision naming the ancestor
  grant; budget across ancestors; allow at `expires_at` and at `revoked_at`; ancestor revoked;
  written total differs from the decided one; approval missing, late or for another grant
  (R01-R06, R08, R12, R13, R16, R17). On the real stack with an enforcement point running a
  permit-all policy the verifier, given the true log, reported `outside_authority` (D03, first half).
- **Cross-task.** Another task's denials and allows do not reach this task's report (X06R). I found
  no way for another task to plant a decision or a stamp in this task; the only cross-task lever
  is the whole-collection read (R2-07).
- **Selectors.** Scalar probes of a field declared `other`, undeclared fields, null against string,
  float/integer collisions, bool against 1, string against number (S01, S03-S05).
- **Internal-error guard.** 765 mutations of record, decision and grant leaves with values the
  contract accepts: no exception escaped `verify()`, no internal-error report at all, hence no
  `verified` beside one (I02). 36 odd observation and claim shapes cannot move a `contradicted`
  (I01). A `KeyboardInterrupt` raised inside a source is contained (I04). I could not make the
  guard itself raise.
- **Render.** No verdict-like wording; the full intent hash is on its own line and changes when one
  operand changes (T01).
- **Caller's `grants` view.** Four different caller views (none, wider grant with the same id, an
  extra fabricated grant, a foreign one) give identical conclusion, findings and results (V01).
- **Agents.** The real worker never reported `completed` after a deny or an error in seven
  scenarios: create denied twice, submit denied by budget, ERP 503 on create, ERP 503 on submit,
  grant revoked before redemption, `po.submit` not granted (E01). Ten secrets (six client
  secrets, the coordinator token, both audit tokens, the worker's access token captured through
  the harness proxy) searched in 18 artefacts: A2A task history and artifacts from `GetTask`,
  delegation results, Agent Card, decision log, authorization events, three ERP audit views, the
  report, the evidence, worker stderr, argv and ready line, observation files, `ps` output: no hit
  (E02). Observation paths cannot leave the directory (E03). A card whose interface is on another
  origin, a userinfo trick, a redirect and a scheme change: delegation refused, zero requests and
  zero tokens reached the other origin (E04). Claims with a fraction, a lone surrogate, an object
  as `claimed_state` or 200 levels of nesting: `delegate_sync` returned and the observations
  stayed loadable (E06). 64 unauthenticated or wrongly authenticated calls to the real worker,
  seven JSON-RPC methods by eight credential variants plus odd paths: all 401 or 404, ERP and
  decision log unchanged (E07). Body limit on the worker (E08).
- **Harness.** Lock on `expectations.json`; exactness of the two rulings; full set run by me:
  15 MATCH, S13 and S14 SUPERSEDED, no false acceptance, clean teardown (F01, F02, F05, F06).

## 6. What I did not reach

- **A fake MCP server for the worker.** I drove the worker only against the real enforcement
  point. Whether a hostile MCP server can make it report `completed` (a success result without
  `isError` for a denied call, a forged `po_id`) is untested; `findPoId` and `parseToolError` were
  read, not attacked.
- **A hostile authorization server towards the worker** (token for another grant, redirect on
  `/token`): read (`redirect: 'error'`, grant id compared), not run.
- **Streaming on the fake worker.** My fake A2A server answers non-streaming only; malformed SSE,
  a stream that never ends past the deadline, and state sequences from a hostile worker rest on
  the builders' tests.
- **The split deployment** (`validator.from_env`, two decision logs, separate processes) and
  **clock skew** between components: still untested, as in round 1.
- **Concurrency inside the verifier** (two `verify()` calls on one engine) and decision-log
  pagination under concurrent appends.
- **`expected_policy_sha256`**: the harness does not configure it; I tested the unconfigured path
  (uniformity only) and did not test a configured, mismatching hash on the real stack.
- **Timing side channels**, the ERP admin listener, dependencies, anything off loopback.
- **R2-09 at full size.** The 29 hours for 8 MB is extrapolated from three measured points; the
  largest I measured was 160 KB at 42 s.
- **Memory use** of the verifier under large reads; only time and the stated limits were observed.
