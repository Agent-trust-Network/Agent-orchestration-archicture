# AA-012 independent review 03 (after fix round 2, commit `a8c6c84`)

Reviewer: Independent Reviewer, round 3. I built none of this and wrote neither earlier review.
Scope (narrow and deep, as instructed): the bounded reads (AA-035), the verifier's own decision
source (AA-034), usefulness regressions, the JSON depth scanner, the text render, and a
spot-check of the earlier attacks. I changed nothing outside `docs/review/AA-012-review-03.md`
and `docs/review/scripts-03/`, and committed nothing.

## Summary

- No wrong `verified` and no wrong `within_authority` was found for a task whose worker is
  quiet while the verifier runs. The bounded reads, the grant-tree cap, the task-stamp
  evaluation and the decision source held against every attack of that kind.
- One wrong `verified` / `within_authority` exists for a worker that acts **during** the
  verifier's run: it mints a grant after the verifier's grant read and writes under it before
  the record reads (R3-01, medium).
- Two usefulness regressions. One order that the verifier cannot canonicalise, written by any
  agent that holds a grant, makes honest work of other tasks `not_establishable`, permanently
  (R3-03, high). Ordinary volume inside a task's grant lifetime does the same (R3-02, medium).
- The decision endpoint is not authenticated (R3-04, low, configuration trust), and the text
  render cuts every new limit statement before its operative words and lets a caller push the
  trust statement off the text (R3-05, medium for a demonstration).
- Honest work on a quiet or moderately busy stack: 13 of 16 cases all good, slowest 1.06 s.
- The JSON scanner is correct against Python's `json` on about 203,000 inputs and linear to 8 MB.
- Every re-implemented earlier attack is still closed.

## 1. What I ran

Environment: `.venv/bin/python` (3.13), real clock, loopback, ephemeral ports, nothing installed.
The stack is the real authorization server, ERP and MCP enforcement point
(`services/erp_mcp/testbed.py`, brought up through `verifier/tests/realstack.py`); the engine
is built in `scripts-03/_c3.py` exactly as `harness/e2e/run_e2e.py` lines 327 to 334 build it.
Every stack was stopped by its context manager; no process was left running.

Builder's suite, re-run by me: `.venv/bin/python -m unittest discover -s verifier/tests -t .`
gives `Ran 278 tests in 30.297s OK`.

| Script | Cases | FAIL | Output (`scripts-03/output/`) |
|---|---|---|---|
| `r3_a_bounded.py` | 14 | 3 (A05a, A05c, A05d) | `r3_a_bounded.txt` |
| `r3_b_decisions.py` | 25 | 1 (B01) | `r3_b_decisions.txt` |
| `r3_c_honest.py` | 16 | 3 (H14, H15, H16) | `r3_c_honest.txt` |
| `r3_d_json.py` | 7 | 0 | `r3_d_json.txt` |
| `r3_e_poison.py` | 4 | 4 (P01 to P04) | `r3_e_poison.txt` |
| `r3_f_render.py` | 3 | 3 (F01 to F03) | `r3_f_render.txt` |

Run any of them from the repository root: `.venv/bin/python docs/review/scripts-03/<script>.py`.
`PASS` means the control held or honest work was reported correctly; `FAIL` means the attack
succeeded or honest work was wrongly failed; exit code 1 if any `FAIL`. `r3_c_honest.py` takes
about 50 s (one case sleeps 30 s); the others take under 2 minutes each.

First failing run kept: the first run of `r3_a_bounded.py` failed in all 12 cases on my own
error (a child grant with a longer lifetime than its parent, refused by the authorization
server with `not_narrower`); after correcting the script the first real run gave A05a and A05b
`FAIL`, of which A05b was a wrong condition in my script (it counted correct `verified`
results). The outputs in `output/` are the final runs.

## 2. Findings

### A. Wrong `verified` or `within_authority`

#### R3-01 (medium) A grant minted during verification hides a write from `field_*` and `record_exists`, and under volume from the authorization conclusion

Wrong report: the task has two orders for V-100 in the ERP before any of the verifier's record
reads: the honest one (submitted, 45,000) and a second one (draft, 99,999). The report says
`submitted: verified field_matches`, `total: verified field_matches`, `range: verified`, each
with an `as_of` later than the second order's `created_at`. In an ERP where other tasks
changed more than 5,000 records since this task's grants began, the same report also says
`within_authority`.

How: the grant list is read once, first (`engine.py:187`, `grants.py:80`), and is only required
to be as of `completed_at` or later. The worker mints itself a child grant after that read
(the authorization server allows self-delegation) and creates an order under it before the
record reads. The per-grant reads do not ask for the new grant. Only `record_absent` and
`count_equals` run the other-grant check that finds a record of this task under an unlisted
grant; `field_*` returns at `outcome.py:433-435` and `record_exists` at `outcome.py:409`
without it. The authorization side finds it with the changed-since read, unless that read is
over budget, which is information only (`authorization.py:530-535`).

The window is not small. The worker can widen it itself: with 450 self-minted grants (under the
cap of 500) the verifier makes 451 decision-log reads between the grant read and the record
reads, and the run takes 0.5 to 0.8 s. The worker knows when to act: verification starts when
it reports completion.

Reproduction: `r3_a_bounded.py`, cases A05a, A05c, A05d. Output:

```
FAIL A05a   second V-100 order (draft, total 99999) under a late grant; late grant listed=False, late order in the ERP before every record read=True (verifier listed 452 grants; ran 0.80s); wrongly verified=['submitted', 'total']; az=not_establishable findings=grant_self_delegation,task_record_under_unlisted_grant not-verified={'one-order': 'not_establishable/task_record_under_unknown_grant'}
FAIL A05c   late grant + field-only intent; ... wrongly verified=['submitted', 'total', 'range']; az=not_establishable findings=grant_self_delegation,task_record_under_unlisted_grant all verified
FAIL A05d   late grant + busy ERP (5,200 other-task changes) + field-only intent; ... wrongly verified=['submitted', 'total', 'range']; az=within_authority findings=grant_self_delegation,unlisted_grant_check_not_performed all verified
```

What limits it: with the S1 intent the report is not clean (A05a: `one-order` and the
authorization conclusion are `not_establishable`). A fully clean report (A05d) needs an intent
without a count or absence criterion on that vendor, and more than 5,000 records changed by
anybody since the earliest `not_before` of the task's grants. The late order is itself allowed
by the enforcement point, so nothing unauthorised was written; what is wrong is the statement
about the records and the `as_of` it carries. Had the order been seen, the window rule would
have answered `stale_inapplicable record_postdates_task_window`.

Proposed fix: read the grant list again after the last record read and require the same set
(or bind every read to the task stamp as a second filter); run the unlisted-grant check for
`field_*` and `record_exists` too; do not let `unlisted_grant_check_not_performed` leave
`within_authority` standing. Owner: verifier builder (AA-035). For the Security Engineer:
whether a delegate may mint grants without limit, and after the task reported completion.

No other wrong `verified` or `within_authority` was produced. See section 5 for what was tried.

### B. Honest work wrongly failed

#### R3-03 (high) One order that cannot be canonicalised, written by any agent with a grant, makes other tasks' honest work `not_establishable`, permanently

Scenario: agent B holds its own valid grant for vendor V-101. It sends one create to the ERP
write door with its worker token (the enforcement point's validator allows it and logs the
allow; HTTP 201). One line item's `sku` is the JSON string `"\ud800"`, a lone surrogate: valid
JSON, accepted and stored by the ERP (`services/sor_erp/server.py:104-106` checks only the
length), not encodable as UTF-8. From then on:

- Every other task with a `record_absent` or `count_equals` criterion on that vendor gets
  `not_establishable other_grant_check_incomplete` for it, because the vendor-filtered read
  contains the record and the whole read is judged malformed (`collect.py:96-100`,
  `aa_contracts/util.py:41`). This also holds for tasks that start afterwards (P02): the
  first-tier read has no time filter, so the record is read until the vendor holds more than
  5,000 orders.
- Every task whose grants began before the order was written also gets authorization
  `not_establishable write_evidence_incomplete` (the changed-since read is malformed).
- Done to V-100, the vendor honest tasks order from, the honest `one-order` criterion fails (P03).
- The worker can do it to itself: its own `contradicted count_mismatch` becomes
  `not_establishable source_malformed` with one more write (P04). This reopens R2-08 at the
  cost of one order instead of 10,001 grants.

Reproduction: `r3_e_poison.py`. Output:

```
FAIL P01    another task's one order (HTTP 201, 1 allow in the log), written during the victim's window: victim was all good, is now az=not_establishable findings=write_evidence_incomplete not-verified={'none-V-101': 'not_establishable/other_grant_check_incomplete'} | ['malformed: records are not canonical JSON values (string is not encodable as UTF-8 (lone surrog']
FAIL P02    a task that starts after the poisoned order exists: az=within_authority not-verified={'none-V-101': 'not_establishable/other_grant_check_incomplete'}
FAIL P03    poisoned order for V-100, then an honest V-100 task: az=within_authority not-verified={'one-order': 'not_establishable/other_grant_check_incomplete', 'none-V-101': 'not_establishable/other_grant_check_incomplete'}
FAIL P04    the worker's own contradicted result: before=contradicted after one more write=not_establishable (...)
```

Nothing is wrongly `verified`; the direction is safe. It is rated high because AA-035's stated
purpose is that a verification no longer depends on other tasks, and here one write by one
agent removes it for everybody, with no way back (the ERP never deletes). I sent it through
the ERP write door; the Python MCP client refuses to encode the string, and I did not try a
raw HTTP client against the MCP endpoint.

Proposed fix: the ERP refuses strings that are not valid Unicode scalar values (ERP service
owner); the verifier judges records one by one, so that one unusable record of another task
does not spoil a read that only decides existence, for which the stamps are enough (verifier
builder).

#### R3-02 (medium) Volume inside the task's grant lifetime makes honest count and absence criteria `not_establishable`

Scenario: honest work, nobody misbehaves. Other tasks changed more than 5,000 orders (or about
620 large ones, 200 lines each) for a vendor that a `count_equals` or `record_absent`
criterion names, since the earliest `not_before` of the task's grants. Both tiers of the
other-grant read are over budget, and a result about to verify becomes
`other_grant_check_incomplete` (`outcome.py:242-248`, `outcome.py:514-517`).

The lower bound is the grant's `not_before`, not the start of the work (`outcome.py:131-137`),
so a grant issued in the morning and used in the afternoon carries the whole day's volume
(H15). The busy vendor need not be the one the task works on (H14).

Reproduction: `r3_c_honest.py`. Output:

```
FAIL H14    5,200 other-task orders for V-103 inside the window 0.326s az=within_authority findings=unlisted_grant_check_not_performed not-verified={'none-V-103': 'not_establishable/other_grant_check_incomplete'}
FAIL H15    grant issued, then 5,200 other-task V-100 orders, then the work 0.451s az=within_authority findings=unlisted_grant_check_not_performed not-verified={'one-order': 'not_establishable/other_grant_check_incomplete'}
FAIL H16    620 large other-task V-100 orders inside the window 1.056s az=within_authority findings=unlisted_grant_check_not_performed not-verified={'one-order': 'not_establishable/other_grant_check_incomplete'}
```

The README documents the rule ("both over budget: the check is not made ... about to be
`verified` is `not_establishable`"). It does not say that ordinary volume reaches it, or that
the lower bound is the grant's start. Any agent with a grant for the vendor can also cause it
on purpose with 620 creates. Old volume is handled well: 20,000 old orders for the same vendor
verify in 0.27 s with the limit stated (H10).

Proposed fix: the ERP audit API needs a filter that excludes or selects by stamp
(`stamped_task_id=`, or "not under these grants", or a count), so that the check asks only for
what it looks for: unstamped records and records of this task. Owner: ERP service owner, then
verifier builder.

### C. Trust and presentation

#### R3-04 (low) The decision endpoint's identity is configuration trust, and the report states it as a fact

`HttpDecisionSource` (`http_source.py:458`) takes a URL and a `pep_id` label from
configuration. Nothing ties the listener to the enforcement point: the transport is plain HTTP,
the verifier presents its bearer credential to whatever listens there, and the records are
checked only for shape and for the filter asked. I pointed the engine at my own listener, which
speaks the same API and serves the real log without its denials. The report for a task with
five denied attempts says `within_authority`, `denied attempts: 0`, no finding, and describes
the log as "read by the verifier from pep-audit"; the limit says "the enforcement point's own".

```
FAIL B01    a listener that is not the enforcement point serves the log without its 5 denials: true denied=5, reported denied=0, az=within_authority, findings=[]; the report calls it 'decision log read by the verifier from pep-audit (3 read(s): by task id and by each grant '
```

This needs a wrong deployment configuration, not a worker's action, so it is low. A listener
that fabricates allows could not make an unauthorised write appear authorised by itself on this
stack, because the real enforcement point does not allow one. It should be stated in the README
and in the limit that the endpoint is whatever the deployment configured. Owner: Security
Engineer (state it, or authenticate the log). Not tested: the split deployment that
`services/erp_mcp/validator.py` describes, where the ERP process and the MCP process each keep
a log; the engine accepts exactly one decision source per enforcement point id.

#### R3-05 (medium for a demonstration) The text render cuts the new statements before their operative words, and a caller can push the trust statement off the text

`render.py:17` cuts every line to 100 columns and `render.py:20` shows six dynamic limits.

- The statement of what remains trusted about the decision log is 244 characters. In every
  report, the honest S1 included, the reader sees:
  `- The decision log is the enforcement point's own, as the verifier read it: a compromised enfor...`
  The words "is not detected" never appear. The fixed line "Assumes an honest authorization
  server, enforcement point, system of record and verifier." is shown whole, and nothing in
  the text names the system of record's own trust beyond that line.
- The bounded-read statements are cut the same way: "covered o...", "was not p...". A reader
  cannot tell from the text that a check was reduced or not made.
- An honest busy report prints "Source erp-audit was unavailable or incomplete for 4 read(s)"
  (`engine.py:245`) for reads that were only over budget. That reads as an outage.
- A caller can add one grant and one observation of another task to its context. Three
  caller-caused lines then come first, and the decision-log statement and "Records of this task
  under an unlisted grant were not looked for" fall into "(4 more limit(s) in the JSON report)"
  (F03).

One-screen promise: the plain S1 report is 39 lines, the busy one 47, the widest line exactly
100. Nothing reads as an overall verdict: I searched the text for "overall", "passed", "score",
percentages and "n of m" and found none. Reproduction: `r3_f_render.py`. Owner: verifier builder.

#### R3-06 (low) Smaller items

- Over the grant-tree cap and with the vendor over the read budget in both tiers, a result that
  should be `contradicted` is `not_establishable source_fetch_failed` (A06d). The README's
  sentence "a flooded grant tree does not turn `contradicted` into `not_establishable`" holds
  only while the vendor is under the budget.
- With the decision log over its read budget the conclusion is correctly `not_establishable`,
  but the findings also list `no_allowed_decision` and `write_without_allow_decision` for
  honest work (B09). They are drawn from a log the same report calls incomplete.
- `within_authority` stands while `unlisted_grant_check_not_performed` is listed (A04, H14 to
  H16). It is the README's stated decision; R3-01 shows what it costs.

## 3. Honest work (part 3)

All cases: the worker creates one order for V-100 (45,000) and submits it; the seven S1 criteria.

| Case | Result | Verifier wall time |
|---|---|---|
| H01 plain S1 | within_authority, all verified | 0.009 s |
| H02 two interleaved tasks | both good | 0.009 s each |
| H03 retry after a transient ERP failure (503) | good | 0.009 s |
| H04 verification at +1 s (`completed_at` = end of work, and = now) | good, both | under 0.02 s |
| H05 verification at +30 s (both forms) | good, both | under 0.02 s |
| H06 after both grants expired | good, both | under 0.02 s |
| H07 root revoked after completion | good | 0.009 s |
| H08 five repeated verifications | all good | max 0.010 s |
| H09 three other tasks writing through the enforcement point (222 calls) | 6 of 6 good | max 0.072 s |
| H10 20,000 old orders for the same vendor | good, limit stated | 0.265 s |
| H11 worker made 60 allowed reads | good | 0.054 s |
| H12 one order of 50 line items | good | 0.025 s |
| H13 four concurrent verifications (two on one engine) | all good | max 0.048 s |
| H14 5,200 other-task orders for another vendor in the window | **`none-V-103` not_establishable** `other_grant_check_incomplete` | 0.326 s |
| H15 grant issued, 5,200 other-task V-100 orders, then the work | **`one-order` not_establishable** `other_grant_check_incomplete` | 0.451 s |
| H16 620 large other-task V-100 orders in the window | **`one-order` not_establishable** `other_grant_check_incomplete` | 1.056 s |

Nothing took more than 5 seconds. The slowest verifier run in any script was 1.06 s (H16); a
tree of 452 grants takes 0.5 to 0.8 s.

## 4. Earlier attacks, spot-checked (part 6)

Re-implemented by me in `r3_b_decisions.py`, not copied. The round-1 authorization attacks
relied on a decision list the caller supplied; under AA-034 only a log that the enforcement
point serves can carry them, so I serve the real log through a transforming listener (a faulty
enforcement point).

Round 1, 10 of the 19 closed attacks: B06 (one allow for two orders: `outside_authority`),
B08 (`allow_record_inconsistent`), B10 (read accounts for a write: `outside_authority`),
B11 (`allow_principal_not_delegate`), B12 (`allow_violates_grant_constraint`),
B15 (`policy_not_uniform`), B20 (`pep_not_expected`), C21 and A06 (second order under a
self-minted child on the real stack: three criteria `contradicted`), A21 (vacuous criteria:
`criterion_unsatisfiable_selector`), A28 (`render_text` refuses another intent). H10 (deep
value) is covered by `r3_d_json.py` D04. All still closed.

Round 2, 5 of the 6 decision-log attacks: D01 (caller omits denials), D02 (caller adds an
allow), D04 (caller fabricates the log from the ERP), D05 (caller omits an allow), D06 (caller
adds a stray allow). In each the report is identical to the one made without the caller's
list, and a limit states the difference. D03 (wrong policy file) was not re-run.

## 5. Controls that held

Bounded reads (`r3_a_bounded.py`):
- A record of the task's own grant written before the window: `record_predates_task_window` (A01).
- Another task's matching record, with the vendor under and over the budget, older and newer
  than the window: never `verified` for this task (A02, A03).
- Two orders where one is asked, with both read tiers over budget: `contradicted` (A04).
- A V-101 order under a late grant: `task_record_under_unknown_grant` (A05b).
- Over the cap (506 grants): honest work is all `verified` and never `within_authority`
  (A06a); extra orders are `contradicted` for every criterion kind (A06b); a record under a
  grant minted after the grant read and before the record read is
  `task_record_under_unknown_grant` (A06c, gap hit at 26 ms); grant list unreadable: nothing
  `verified` (A07).
- 150 status changes by the worker while a three-page read of its own grant is verified twelve
  times: only `verified|contradicted|contradicted` and `stale|stale|contradicted` (A08).
- The ERP has no delete and no reorder; its cursor is a keyset over `po_seq`; `updated_after`
  is a strict comparison of fixed-width strings and the verifier's format matches the ERP's
  (read in `services/sor_erp/store.py` and `server.py`, not attacked further).

Decision source (`r3_b_decisions.py`):
- An allow with no task is found by grant: `decision_task_mismatch` (B02). An allow with
  neither task nor grant leaves the write unaccounted: `outside_authority` (B03).
- The same `decision_id` with other content in the by-grant read: `decision_id_conflict` (B04).
- An allow naming another task's grant: `allow_without_task_grant` (B05).
- 30 denials: conclusion unchanged, 20 listed and one summary line, count 30 (B06). 30 denials,
  30 self-delegations and one violating allow: `outside_authority`, the serious findings first
  in the JSON and in the text (B07). The cap cannot change a conclusion: one finding per code
  always remains and the ranking puts the serious classes first.
- The real log paged two at a time while this task and another keep logging: 8 of 8 good, no
  repeated id (B08). The cursor is an index into an append-only list.
- A log over the read budget: `decision_log_incomplete`, never `within_authority` (B09).
- A worker cannot choose the `task_id` or `grant_id` of a decision: both come from the
  authorization server's introspection (`services/erp_mcp/enforcer.py`, read, and B10 for the
  spare allow without an id, which accounts for nothing).

JSON scanner (`r3_d_json.py`): 2,460 valid documents of depth 0 to 40 with brackets, quotes,
backslash runs and unicode escapes in strings, as `str` and `bytes`: no disagreement with two
independent reference depths (D01). Depth 31, 32, 33 in three shapes with 23 strings (D02).
Tokens across 4 KiB, 64 KiB and 1 MiB offsets (D03). 23 invalid inputs, nesting to 100,000
included: none accepted, none crashed (D04). 14 valid documents: only "500,001 values" refused
(D05). 200,000 random strings (D06). Time is linear: 8 MB costs 7.6 to 8.3 times 1 MB, worst
scan 0.66 s, worst whole parse 0.88 s (D07). Differences from `json`, all on purpose: NaN and
duplicate keys refused. One difference that matters: `"\ud800"` is accepted as a value, which
is the entry to R3-03.

## 6. What I did not reach

- The moving-snapshot rule with a mutable filter. A `monotone` read filtered on `status` can
  miss a record whose status changes between pages, and with the task-stamp evaluation each
  criterion makes its own read at its own moment. I reasoned about it and did not build the race.
- A record with this task's grant and another task's stamp. The real stack cannot produce it.
- The decision log at its real limit (100,000 decisions); I used reduced page limits.
- A backwards or frozen clock in the ERP. `run_e2e.py` uses the real clock.
- The split deployment with two decision logs; a source that pages by offset or deletes.
- The CLI, the agents, the end-to-end harness run, the enforcement attacks (C series), R2-02 to
  R2-06 and R2-10 to R2-15. None was in scope.
- The lone-surrogate string through the MCP endpoint (only through the ERP write door).
- D03 of round 2, H07 and H08 of round 1.

## 7. Judgment

The outcome and authorization conclusions are fit to demonstrate to an outside technical
audience as a scripted demonstration on a stack the presenter controls, with the documented
limits, if two things are said or fixed first: R3-01 (the report is a statement about the
grants as first read; a worker acting during the run can add a write it does not see) and
R3-05 (the text must show the trust statement whole).

They are not yet fit for a session in which the audience, or an agent the presenter does not
control, can write to the ERP: one order (R3-03) makes every later verification on that vendor
`not_establishable`, and it cannot be undone. That should be closed before any hands-on use.

Reasons for the first part: across 69 cases I could not obtain a wrong `verified` or
`within_authority` for finished work with a quiet worker; every degraded read went to
`not_establishable` or stayed `contradicted`; over the cap nothing was `within_authority`; the
caller can no longer move the report; the earlier attacks are closed; honest work verifies in
well under a second up to 20,000 old orders.
