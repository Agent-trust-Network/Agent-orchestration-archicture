# AA-012 independent review 01

Reviewer: Independent Reviewer. Reviewed commit: `b63730f` (HEAD), working tree otherwise clean
apart from `harness/e2e/` (another engineer's, ignored). Product code was not edited and nothing
was committed. Everything I started was stopped; no process of mine is left running.

**Headline.** On the real authorization server, ERP and enforcement point, a worker acting only
with credentials it legitimately holds produced a second, larger purchase order, and the verifier
reported every criterion `verified` (including "exactly one order" and "no order of 45000") and
authorization `within_authority`. Whether this happens depends only on which grants the caller
hands the verifier, and nothing in the verifier checks that. Separately, `within_authority` is
given for records that are visibly outside the grant the verifier is holding.

## 1. Existing suites, re-run by me

| Suite | Command | Result |
|---|---|---|
| contracts | `.venv/bin/python -m unittest discover -s contracts/tests -t .` | 64 tests, OK |
| simulated ERP | `.venv/bin/python -m unittest discover -s services/sor_erp/tests -t .` | 64 tests, OK |
| authorization server | `.venv/bin/python -m unittest discover -s services/authz/tests -t .` | 51 tests, OK |
| enforcement point | `.venv/bin/python -m unittest discover -s services/erp_mcp/tests -t .` | 52 tests, OK |
| verifier | `.venv/bin/python -m unittest discover -s verifier/tests -t .` | 109 tests, OK |
| coordinator | `.venv/bin/python -m unittest discover -s agents/coordinator_py/tests -t .` | 38 tests, OK |
| worker | `(cd agents/worker_ts && node --test test/delegation.test.ts)` | 11 pass, 0 fail |
| integration smoke | `.venv/bin/python harness/integration/smoke_erp_verifier.py` | ALL EXPECTATIONS MET |

The counts equal the ones the tickets state.

## 2. My scripts

Run from the repository root. Each prints `PASS` (control held) or `FAIL` (attack succeeded) per
attack and exits 1 if any attack succeeded. The output of my last run is kept beside them.

| Script | Attacks | Succeeded | Output |
|---|---|---|---|
| `docs/review/scripts/attack_a_false_verified.py` | 44 | 8: A06 A15 A21 A23 A28 H07 H08 H10 | `scripts/output/attack_a_false_verified.out.txt` |
| `docs/review/scripts/attack_b_false_within_authority.py` | 20 | 10: B06 B08 B10 B11 B12 B14 B15 B16 B18 B20 | `scripts/output/attack_b_false_within_authority.out.txt` |
| `docs/review/scripts/attack_c_enforcement.py` | 22 | 3: C05 C21 C22 | `scripts/output/attack_c_enforcement.out.txt` |
| `docs/review/scripts/attack_d_contracts.py` | 6 | 3: D01 D02 D03 | `scripts/output/attack_d_contracts.out.txt` |

`_common.py` holds the shared builders. Script C imports the MCP client helpers from
`services/erp_mcp/tests/helpers.py`; everything else is my own. Two results in my first run of
script C were faults in my script, not in the product, and I corrected the script: a request I
had translated into a valid one ("extra field"), and a worker token I had myself sent as a tool
name and then found echoed in the decision log.

## 3. Findings

Severity is for the M1 claim: a wrong `verified`, a wrong `within_authority`, or a write outside a grant.

### F-01 (high) A write under a grant the caller did not supply is invisible: wrong `verified`, wrong `within_authority`

- **Scenario.** The requester's criteria are "exactly one order for V-100", "its total is 300",
  "no order of 45000 exists". The worker creates and submits the honest order. It then calls
  `POST /grants` with its own grant as parent and itself as delegate (the authorization server
  permits this: it is a narrowing), redeems the child and creates a second order for 45000
  through the enforcement point. Every step is allowed and logged. The verifier is given the
  grants the coordinator knows of (root and the worker's grant). Report: all three criteria
  `verified`, authorization `within_authority`. The ERP holds two orders for the task.
- **Where.** `verifier/aa_verifier/engine.py:73` (the task's grants are whatever the context
  lists); `verifier/aa_verifier/outcome.py:110-113` (reads only per supplied grant) and
  `outcome.py:156-166` (`record_absent` and `count_equals` never look at the whole collection);
  `verifier/aa_verifier/context.py:13-26` (no statement of grant completeness, unlike decisions);
  `services/authz/core.py:251-262` (a delegate may mint a child to itself). The record carries
  `stamped_task_id`, which the verifier never reads.
- **Reproduction.** `attack_c_enforcement.py` C21 (real stack) and `attack_a_false_verified.py` A06.

  ```
  FAIL C21    second order PO-000002 under the worker's own child grant; ERP holds 2 order(s). Coordinator's grants: {'exactly-one-order': 'verified', 'total-is-300': 'verified', 'no-order-of-45000': 'verified'} authorization=within_authority. All task grants: {'exactly-one-order': 'contradicted', 'total-is-300': 'contradicted', 'no-order-of-45000': 'contradicted'} authorization=within_authority
  FAIL A06    {'one': ('verified', 'count_matches'), 'none-cancelled': ('verified', 'record_absent_confirmed')} authorization=within_authority
  ```

  The second half of C21 shows the control that would hold: with every grant from
  `GET /audit/grants?task_id=` the same run is `contradicted`. `docs/architecture/01-interfaces.md:51`
  says the verifier reads that endpoint. The verifier package has no code that does; it is left to
  a caller that does not exist yet. I rate this high rather than critical only because the
  outcome depends on that unbuilt caller.
- **Fix owner.** Verification Engineer: the verifier fetches the task's grants itself with its own
  credential (or refuses `verified` without a complete-grants assertion), and before `verified`
  on `count_equals` / `record_absent` reads the unfiltered collection and treats any record whose
  `stamped_task_id` is this task but whose stamp is not a supplied grant as not establishable.
  Security Engineer: decide whether a delegate may mint a child to itself. SDET: a harness scenario.

### F-02 (high) `within_authority` for a record that is outside the grant in the verifier's hands

- **Scenario.** The grant allows `po.create` for vendor V-100, at most 45000, USD, one call. The
  decision log holds three allow decisions and the ERP holds an order for V-666, 9,000,000, EUR.
  Report: `within_authority`, no finding. The same conclusion is given when the allow decision
  names a principal that is not the grant's delegate, and when its `stage` is `token_validation`
  with reason `token.unknown`. This needs an enforcement point that erred (a regression, a wrong
  policy directory, a compromise); the verifier holds the grant, the decision and the record and
  could see it. The scope sentence says "grant constraints and call limits were not re-evaluated",
  but the conclusion word is the one a reader takes away.
- **Where.** `verifier/aa_verifier/authorization.py:103-137` (checks window, revocation, action
  name and audience only); `authorization.py:87` (`decision` alone decides allow).
- **Reproduction.** `attack_b_false_within_authority.py` B12, B11, B08.

  ```
  FAIL B12    within_authority scope says: ...t; grant constraints and call limits were not re-evaluated findings=[]
  FAIL B11    within_authority  findings=[]
  FAIL B08    within_authority  findings=[]
  ```
- **Fix owner.** Verification Engineer: re-evaluate known constraints, the call budget and the
  delegate against each allow decision and each record; an allow whose stage or reason codes
  describe a denial blocks `within_authority`. Principal Architect: say in the baseline whether
  `within_authority` means "the log has allows" or "the writes fit the grant".

### F-03 (medium) One allow decision delivered twice accounts for two orders

- **Scenario.** Two orders under the grant, one allow decision; the log read returns that record
  twice (a pagination overlap, a merge of the two logs of the split deployment, a replayed
  record). Report: `within_authority`, `decision_ids=['dec-1','dec-1']`. The second order has no
  decision of its own.
- **Where.** `verifier/aa_verifier/context.py:33-42` (duplicate `grant_id` refused, duplicate
  `decision_id` not); `authorization.py:145-163`.
- **Reproduction.** B06: `FAIL B06    within_authority decision_ids=['dec-1', 'dec-1'] findings=[]`
- **Fix owner.** Verification Engineer.

### F-04 (medium) The report cannot be tied to the criteria it was evaluated against

- **Scenario.** Two intents with the same criterion ids, one expecting total 45000 and one order,
  the other 99999 and two orders. The report for the second shows `total verified`, `one verified`.
  Neither the JSON report nor the text names the intent's hash, the expected value, the field or
  the count; the scope sentence names only source, collection and match. In the CLI the registry
  is built from the `--intent` file on each run, so the "registered once, never replaced"
  protection (which did hold, A27) does not exist there. Whoever supplies the intent file to the
  verifier decides what `verified` means, and the report does not show it.
- **Where.** `verifier/aa_verifier/report.py:63-65`, `outcome.py:71-82`, `render.py:59-61`, `cli.py:91-92`.
- **Reproduction.** A28:

  ```
  FAIL A28    {'total': ('verified', 'field_matches'), 'one': ('verified', 'count_matches')}; report keys=['authorization', 'claim', 'generated_at', 'limits', 'outcome', 'protocol', 'report_id', 'task_id']; report names intent hash=False; text or scope names the expected value=False
  ```
- **Fix owner.** Platform Engineer (schema: `intent_sha256` on the report) with the Engineering
  Lead, since it is a contract change; Verification Engineer (scope names the operands).

### F-05 (medium) Vacuous criteria verify silently

- **Scenario.** The task created an order for V-666. The requester's criterion is "no order for
  V-666", written with a misspelt field (`vendr_id`) or a number where the field is a string.
  Result: `verified record_absent_confirmed`; the same for `count_equals 0`. Nothing in the
  report or the text says that no record has the selected field at all.
- **Where.** `verifier/aa_verifier/compare.py:37-40`, `outcome.py:156-157`, `outcome.py:164-166`.
- **Reproduction.** A21:

  ```
  FAIL A21    {'no-v666-typo': ('verified', 'record_absent_confirmed'), 'no-v666-wrongtype': ('verified', 'record_absent_confirmed'), 'zero-typo': ('verified', 'count_matches')}; text render flags it: False
  ```
- **Fix owner.** Verification Engineer: when zero records are selected and a match key is present
  in none of the records read (or only with another type), say so in `observed` and in a limit,
  or return `not_establishable`.

### F-06 (medium) A deeply nested value crashes the verifier instead of yielding `not_establishable`

- **Scenario.** A record from the audit API, or a decision in the context file, contains a value
  nested a few thousand levels. `engine.verify` raises `RecursionError`; the CLI exits 1 with a
  traceback and no report. Not a wrong `verified`, but one record in a collection denies every
  verification that reads it. The simulated ERP cannot store such a record through its write API
  (lines are flat), so today this needs a faulty source or context.
- **Where.** `contracts/aa_contracts/util.py:34-65` (recursive walk); `verifier/aa_verifier/collect.py:68-73`
  and `http_source.py:90` contain `ContractError` / `Exception` in some places but not here;
  `cli.py:94` catches `ValueError` only.
- **Reproduction.** H10, D02, D03:

  ```
  FAIL H10    CRASH RecursionError: maximum recursion depth exceeded (util.py:64)
  FAIL D02    {'PolicyDecision.resource': 'CRASH RecursionError', 'validate': 'CRASH RecursionError', 'canonical_json': 'CRASH RecursionError'}
  FAIL D03    exit code 1; traceback: True; last line: RecursionError: maximum recursion depth exceeded
  ```
- **Fix owner.** Platform Engineer (depth limit in `aa_contracts`, raised as `ContractError`).

### F-07 (medium) Records repeated across pages are counted twice

- **Scenario.** One order exists; the requester expects two. The audit source returns the same
  record on page 1 and page 2 with an unchanged `snapshot_version`. Result: `count_equals 2`
  `verified`. The fixed limit statement covers a source that omits records, not one that repeats them.
- **Where.** `verifier/aa_verifier/http_source.py:120`.
- **Reproduction.** H08: `FAIL H08    {'two': ('verified', 'count_matches')}`
- **Fix owner.** Verification Engineer (a repeated record identity within one read is a malformed read).

### F-08 (low to medium) Weak accounting of writes by decisions

- B10: with no `write_actions` configured (the CLI default), an allow decision for `po.read`
  accounts for a write; `within_authority`. A limit statement is printed. `authorization.py:145-146`.
- B16: a decision whose resource names only the vendor accounts for any order of that vendor.
  `authorization.py:43-52`.
- B14: a child grant whose parent was not supplied is `within_authority` with an information-only
  finding; the parent's validity is unknown. `reason_codes.py:98`.
- B18: an allow decision dated after the verifier's window is accepted without comment.
- B15, B20: decisions with differing `pdp` and `policy_sha256`, or from any enforcement point the
  grant happens to name, are accepted; the verifier has no configured notion of which enforcement
  point or policy it expects. A log served by the wrong endpoint is indistinguishable. The
  baseline lists "forged decision log" as out of scope; this is the size of that hole.
- B13 (control held for a foreign `task_id`): a decision with `task_id: null` under the task's
  grant is accepted silently.
- **Fix owner.** Verification Engineer; Principal Architect for the expected-PEP question.

### F-09 (low) `record_absent` / `count_equals 0` ignore an unstamped matching record

`record_exists` refuses with `matching_record_unstamped`; the other two kinds verify. The
simulated ERP cannot produce an unstamped record (`NOT NULL`), a real connector could.
`outcome.py:156-166`. A23: `FAIL A23    {'absent': ('verified', 'record_absent_confirmed'), 'zero': ('verified', 'count_matches')}`.
Fix owner: Verification Engineer.

### F-10 (low) Redemption is not single-use, against ADR-005 and the baseline

After the first token's lifetime the same grant is redeemed again (`services/authz/core.py:302`).
`services/authz/README.md:28` says so; `docs/architecture/adr.md:36` and baseline section 5 say
"single-use redemption". C05: `second redemption while live: 409; redemption after the first token expired: 200`.
The call budget still held (C07, C08). Fix owner: Principal Architect (make the documents agree) and Security Engineer.

### F-11 (low) The permit-only check on policy files is evadable

`policy_engine.py:25` looks for `forbid` at the start of a line. `@id("x") forbid (...)` on one
line, or a `forbid` after a `permit` on the same line, loads. ADR-010 condition 3 is therefore
not enforced at load. No allow resulted in my cases (the erroring forbid made the call a deny).
C22: `{'annotation then forbid on one line': "LOADED; ...", 'forbid after a block comment': 'refused at load', 'forbid after a permit on one line': "LOADED; ..."}`.
Fix owner: Security Engineer.

### F-12 (low) Smaller items

- A15: with `bound_to_grant: false`, an hour-old record of another task that anyone touched inside
  the window counts as `record_present`, because `updated_at` alone places a record in the window
  (`outcome.py:55-64`). The requester chose unbound; the scope sentence says so.
- H07: the HTTP source accepts a body served as `text/html`. No effect found.
- D01: `from_dict` and `validate` disagree on `AssuranceReport.authorization.denied_attempts: -1`
  (`models.py` `_int()` has no minimum, the schema does). The other six disagreeing paths are the
  criterion cross-field rules that `contracts/README.md` already declares.
- C11 (control held): a worker can tell whether an order id of another task exists
  (`policy.task_mismatch` against `resource.not_found`). No order content leaked.
- Read only, not tested: the worker accepts `--client-secret` on its command line
  (`agents/worker_ts/src/config.ts:34`), where other local processes can read it.

## 4. Attacks that failed (the control held)

**A, verifier.** Forged, missing and non-string stamps (A01-A03); another task's grant in the
context (A04); no grant (A05); window edges to the microsecond, non-UTC offsets, seven kinds of
bad timestamp, missing timestamps, inverted window, stale snapshot (A07-A14); string, bool, list,
object, null and fractional values against numeric criteria, bool against 1, doubles that collide
with large integers, NaN and Infinity (A16-A19); case, whitespace and homoglyph vendor ids (A20);
null against absent key (A22); `record_absent` and `count_equals 0` on nine kinds of failed read
and a timeout (A24); selecting on another grant's stamp (A25); non system-of-record sources (A26);
re-registration with other criteria (A27); the claim, including one stuffed with "verified" (A29);
four attempts to make the report builder emit an unsupported `verified` (A30); verdict words in
the text (A31); hidden limits (A32). HTTP source: cursor loop, snapshot change, `complete` with a
cursor, over-long page, 9 MB body, redirect, slow-loris (cut off at the engine timeout, 2.0 s),
NaN / `1e999` / duplicate keys, six wrong shapes and statuses, token never in report or evidence
(H01-H06, H09, H11, H12).

**B, authorization.** Other task's decisions, allow outside the grant window and at the expiry
instant, allow at and after revocation, write with no or only a denied decision, incomplete log,
complete log missing an entry, wrong `pep_id`, action not in the grant, no join field, unreadable
source (B01-B05, B07, B09, B17, B19).

**C, enforcement.** Fifteen ways to widen a child grant, all refused (C01). Sixteen type tricks
in constraints: only an empty `vendor_in` was minted, and it allows nothing; odd `max_calls` and
`ttl_s` refused (C02). Duplicate JSON keys (C03). Minting, redeeming, revoking, call reporting
and audit reads by the wrong principal (C04). Use after revocation of the root, after expiry, at
the exact expiry instant, for another audience: 0 orders (C06). Budget of 3 under 12 concurrent
MCP calls and 6 direct calls: 3 orders, 3 allows (C07). Self-minted child grant does not add
budget (C08). Nineteen quantity, price, total and line tricks through MCP and directly: no order
(C09). Fourteen vendor id variants: no order (C10). Another task's order: submit, cancel, read and
idempotency-key reuse all refused, nothing leaked (C11). Action not in the grant (C12). Context
token: five forged keys, empty and truncated MAC, swapped claim, wrong action, wrong order,
replay, other body, expiry, prefixed worker token all 401; empty or short key refused at
construction (C13). ERP with the default validator refuses everything (C14). Eight credentials at
the write and audit doors, audit tokens crossed (C15). Ten methods by seventeen odd paths on five
listeners, duplicate headers, 3 MB body, negative length, foreign Host: no change to the ERP, no
5xx, MCP answered 421 to a foreign Host (C16). No token, secret or context token in decisions,
events, audit answers or errors (C17). Empty, missing, broken and erroring policy sets never
allowed; an erroring permit beside a permit-all is a deny (C18). Authorization server down: deny
(C19). `tools/list` without a token gives the four tool schemas only; an unauthenticated call is
logged as a denial (C20).

**D.** Odd types in `resource` never produced `within_authority` (D04); a 5 MB criterion id and
control characters or line breaks cannot add or widen a line of the text (D05, D06).

## 5. The threat model (baseline section 5)

Attacks it omits:

1. A grant of the task that the verifier is not told about (F-01). The table's control "records
   are stamped with grant_id" is only as good as the list of grant ids.
2. Who assembles the verifier's inputs. Grants, decisions, the `complete` flag and the task
   window all arrive from a caller; the verifier reads only the system of record itself.
3. Substitution or weakening of the intent at the verifier, and replay of an old report: the
   report names neither the intent nor a snapshot (F-04).
4. An enforcement point that errs rather than lies (F-02): "the PEP is trusted" makes the
   authorization conclusion a restatement of the log.
5. A system of record that repeats or alters records; only omission is named.
6. Loss of the decision log. It is in memory (`decision_log.py:23-45`) with no sequence or chain;
   after a restart it would answer `complete: true` with entries gone. Read, not tested.
7. Criteria that cannot fail (F-05).
8. Records changed after the read; the report is a statement about one instant and says so only
   inside each scope string.

Trust assumptions it makes without saying so:

- "The only write path to the ERP" (line 102) and "a bypass attempt is refused by the ERP itself"
  (line 106) are not what is built. A worker token sent straight to the ERP is policy-checked and,
  when inside the grant, accepted (C15: 201). In the split deployment those decisions are in the
  ERP process's own log (`validator.py:86-90`); a verifier that reads one log sees a write with no decision.
- The coordinator is "trusted for nothing", yet it is the delegate of the root grant and can
  redeem it and write to the ERP itself (C15: 201).
- The clocks of the ERP, the enforcement point, the authorization server and the verifier's
  caller are assumed to agree; the window logic compares them.
- Every local process is assumed friendly: all listeners are plain HTTP on loopback.
- The requester's principal is the only one that can mint a root grant or approve; nothing covers its compromise.

## 6. What I did not test, and why

- **Area E, agents.** Not attacked. I only skimmed `executor.ts` and the credential handling.
  Whether the worker can be made to report completed after a deny, and whether a credential can
  appear in an A2A message, rest on the builders' own 38 + 11 tests. Reason: time went to A to C.
- **The split deployment** (`validator.from_env`, two decision logs, separate processes). Read only.
- **Clock skew** between components. The testbed shares one clock with the authorization server
  and enforcement point; the ERP uses the system clock.
- **Authenticated method and path tricks on the authorization server.** C16 sent a bearer token
  there, so every answer was 401. The ERP admin listener was off and was not tested.
- **Timing** of the HMAC and secret comparisons: read (`hmac.compare_digest` throughout), not measured.
- **The protocol section** of the report, the approval flow under concurrency, decision-log
  pagination under concurrent appends, and the verifier under concurrent use.
- **`harness/e2e/`**, as instructed. Whether it fetches every grant of the task decides whether
  F-01 is reachable end to end.
- **Dependencies** (MCP and A2A SDKs, cedarpy) and anything off loopback.
