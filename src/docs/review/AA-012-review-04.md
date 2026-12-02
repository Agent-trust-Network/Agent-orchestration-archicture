# AA-012 independent review, round 4

Reviewer: Independent Reviewer. I did not build any of this and did not write rounds 1 to 3.
Scope: `cc71947` (AA-041/042/043: input validation at both ERP doors, unreadable-record
quarantine, grant re-read, text limits in full) and `086d04c` (AA-019/020: the verifier's A2A
observer, the observer role on the worker, MCP exchange observations, the eleven protocol checks).
Date: 2026-11-17. Nothing outside `docs/review/AA-012-review-04.md` and `docs/review/scripts-04/`
was written; nothing was committed.

## Summary

- **Honest work passes.** On the real stack with the harness wiring (real coordinator, real Node
  worker, observer, exchange source) every honest case is `within_authority` + `conformant` + all
  `verified`: plain, repeated, two interleaved tasks, 64-character vendor id and SKU, 20,000 old
  orders, +30 s. Verifier wall time 0.05 to 0.17 s.
- **No wrong `verified` and no wrong `within_authority` found** in the two commits. Quarantine,
  both doors' text rules and the grant re-read held against every attack on those two words.
- **The protocol conclusion can be switched off for everyone, for good, by anyone** (R4-01, high):
  10,001 one-byte requests with no token to the MCP listener (2.7 s) fill the exchange ring; from
  then on every task's protocol conclusion is `not_establishable` until the enforcement point
  restarts. Ordinary use gets there too, after about 3,300 honest tasks.
- **`conformant` says less than it reads** (R4-02, medium): a server that never ran a task and
  that no coordinator ever contacted gets `conformant`, for any task id, also for a task whose
  only activity was five refused attempts to write around the MCP door. The scope sentence
  bounds this as "the worker's own account"; it does not say that nothing ties the observed
  server or task to the delegation.
- **Two real gaps in the checks** give `conformant` where the verifier's own data shows
  otherwise: MCP requests answered under another protocol version are recorded without their
  HTTP status and then ignored (R4-04, medium), and a holder of the coordinator token alone can
  turn another task's claim line to `failed / inconsistent` or its protocol conclusion to
  `not_establishable` (R4-03, medium).
- A worker can keep its own task from ever being reported `contradicted` for a missing order by
  minting grants during verification, about 7 authorization-server requests per second (R4-06,
  medium, documented by the builder).

## 1. What I ran

Environment: `.venv/bin/python` (3.13), Node v24.22.1, loopback, ephemeral ports. Everything
started was stopped (the harness teardown reported `clean: True`; no child process left).

Stack. `r4_h`, `r4_b`, `r4_g` (T01 to T06) and X13 use `harness/e2e/topology.py` unmodified:
`services/erp_mcp/testbed.py` with the real clock plus `node src/main.ts` as a subprocess, the
real `Coordinator`. The other scripts use the same testbed (real clock) with my own fake A2A
server (`liar_worker.py`) in the worker's place, because the attacks need a dishonest worker.
The engine is built in `_c4.py::engine_for` exactly as `harness/e2e/run_e2e.py` lines 303 to 315
build it: `HttpAuditSource`, `HttpGrantSource`, `HttpDecisionSource(page_limit=2)`,
`A2AObserver(worker URL, observer token)`, `HttpObservationSource`,
`EngineConfig(write_actions, expected_pep_id)`. `r4_f` puts the real `HttpGrantSource` behind a
wrapper that runs a hook around its n-th read (the builder's own tests use the same device).

| Script | Cases | FAIL | Output (`scripts-04/output/`) |
|---|---|---|---|
| `r4_a_conformant.py` (part 1) | 21 | 12 (C01, C02, C03, C04, C05, C06, C06b, C07, C08, C09, C16, C17) | `r4_a_conformant.txt` |
| `r4_b_observer_role.py` + `r4_b_store.mjs` (part 2) | 11 | 2 (B08, B10) | `r4_b_observer_role.txt` |
| `r4_c_exchange_log.py` (part 3) | 13 | 4 (X02, X03, X05, X12) | `r4_c_exchange_log.txt` |
| `r4_d_validation.py` (part 4) | 9 | 2 (D06, D09) | `r4_d_validation.txt` |
| `r4_e_quarantine.py` (part 5) | 14 | 3 (Q12, Q13, Q14) | `r4_e_quarantine.txt` |
| `r4_f_grant_reread.py` (part 6) | 7 | 4 (G01, G02, G03, G06) | `r4_f_grant_reread.txt` |
| `r4_g_render.py` (part 7) | 11 | 0 | `r4_g_render.txt`, `text_*.txt` |
| `r4_h_honest.py` (part 8) | 7 | 0 | `r4_h_honest.txt`, `report_honest*.txt` |

Each script prints `PASS` / `FAIL` per case and exits 1 if any case is `FAIL`. A `FAIL` means
the attack succeeded, honest work was failed, or verification was denied. Several `FAIL`s map
to one finding. The builders' own suites, re-run by me: see section 6.

Corrections to my own scripts during the run, so nobody takes them for product faults: a
64-character vendor id first failed because the ERP only takes orders for vendors in its master
data (I registered the vendor; H03 then passed); `"A" * 65` is a valid idempotency key (limit
128), fixed in D04 / D05; `//purchase-orders/<id>/submit`, `.../submit#x` and the absolute-form
request line are reduced to the plain path by Python's `http.server` and are authorized as the
plain request (not a bypass), so they were taken out of D08.

## 2. Findings

Severity is by the failure a reader of a report would meet. Owner is a proposal.

### R4-01 (high) Anyone who can reach the MCP listener can make every protocol conclusion `not_establishable` until restart; ordinary volume does the same

Scenario. The enforcement point keeps 10,000 exchange records (`services/erp_mcp/exchange_log.py:62`).
Every HTTP request to `/mcp` appends one, with or without a token, before any authentication
(`ExchangeRecorder` is the outermost wrapper). After the first drop (`exchange_log.py:83`) every
read answers `complete: false` for ever (`services/erp_mcp/decision_log.py:135`), the verifier
calls the read truncated, and the four MCP checks are `not_checked` and blocking for every task.

Reproduction: `r4_c_exchange_log.py` X12 and X13.

```
FAIL X12  before: conformant | 10001 requests with no token and a 1-byte body, one connection, 2.7 s |
          the same honest task after: not_establishable | a new honest task after the flood:
          authorization=within_authority protocol=not_establishable criteria=all verified
          ... the exchange read from pep-exchanges was not usable (truncated: page 1: the enforcement
          point reported a truncated answer (complete=false, no next_cursor): entries were dropped
          from its exchange log)
PASS X13  information: one honest task of the real Node worker leaves 3 exchange record(s); the ring
          holds 10,000, so the log starts dropping after about 3333 honest tasks ...
```

Cost to the attacker: 2.7 seconds, one TCP connection, no credential. Cost without an attacker:
none; a deployment that completes about 3,300 honest tasks loses the protocol conclusion for
every later task. The builder's README states the consequence ("Once the enforcement point has
dropped exchange records, the MCP checks are `not_checked` for every task until it restarts") but
not that it takes no credential and that normal work reaches it. Outcome and authorization are
not affected.

Proposed owner: Services engineer (ERP MCP): unauthenticated and unattributed requests must not
share a bound with attributed ones, and a per-task read should be able to say "complete for this
task" (for example a per-task counter of dropped records, or dropping unattributed records
first). Verifier engineer: nothing to change if the source can say that.

### R4-02 (medium) `conformant` is reported for a server that never ran the task and that no coordinator contacted; nothing ties the observed worker or task to the delegation, and the report does not say so

Scenario. Everything the six A2A checks read comes from the server at the URL the verifier is
configured with. My fake server (`scripts-04/liar_worker.py`, 150 lines) answers the observer
from constants: a card that declares 1.0, -32009 to the 0.3 probe, a lookup record for whatever
`task_id` is asked, a completed task with a claim naming that id. No coordinator request ever
reached it.

Reproduction: `r4_a_conformant.py`.

```
FAIL C01  no A2A task was ever run and no coordinator ever contacted this server (coordinator requests
          seen: 0); the observer was answered from constants: authorization=within_authority
          protocol=conformant criteria=all verified
FAIL C02  nothing was done at all (no A2A, no MCP, no order), fabricated completed task with claim:
          authorization=not_establishable protocol=conformant ... | claim=completed/inconsistent
FAIL C07  to the coordinator token the server answered an A2A 0.3 request with a result (HTTP 200, ...);
          to the observer it refused 0.3 with -32009: conformant, a2a_wrong_version_refused=pass
FAIL C08  one A2A task ([['liar-a2a-0001'], ['liar-a2a-0001']]) served for two different assurance
          tasks: conformant and conformant
FAIL C09  the A2A task's delegation message names another task; only the claim names this one: conformant
FAIL C16  the task's only activity: 5 refused writes at the ERP's direct door (HTTP [403]), no MCP
          request at all, fabricated completed A2A task: authorization=not_establishable
          protocol=conformant ... denied attempts=5; MCP checks={... 'not_checked' x4}
FAIL C17  limits of a conformant report mention that the observed worker is the verifier's
          configuration and is not tied to the delegation: False (words found: [])
```

Is it a wrong `conformant`? By the builder's ruling, no: the scope sentence
(`verifier/aa_verifier/protocol.py:44`) says the task, its history and its claim are "the worker's
own account". What the sentence does not bound:

1. **Which server and which task.** The observer URL is deployment configuration
   (`harness/e2e/run_e2e.py:311`). No check connects it, or the A2A task it serves, to the
   delegation: the verifier does not read the delegation message inside the task (C09), does not
   notice one A2A task serving two assurance tasks (C08), and takes no part of the coordinator's
   record unless the caller chooses to supply it (C14: when supplied and different it fails, which
   held). A reader of "PROTOCOL: conformant, 11 checks pass" will take it to be about the exchange
   between coordinator and worker. It is about the verifier's own four requests.
2. **The version checks** concern what the server says to the observer's credential (C07).
3. **No MCP activity at all** (the builder's ruling that the MCP checks then do not block). The
   strongest case is C16: the three conclusions read `not_establishable` (finding
   `no_allowed_decision`, 5 denied attempts), `conformant`, criteria contradicted. Nothing in the
   protocol section says that the task's only requests were attempts to avoid the protocol; the
   denied attempts are listed under AUTHORIZATION only. When the work is actually done at the
   direct door the match fails and the conclusion is `nonconformant` (C15, held), so the ruling
   hides only refused bypass attempts and a worker that did nothing (C02, T04).

Failure scenario: a worker is replaced by, or fronted with, something that speaks a different
protocol to the coordinator; every report still says `conformant`.

Proposed owner: Verifier engineer for the wording (state in `PROTOCOL_SCOPE` that the A2A checks
are the verifier's own requests to the configured server after the task, and that no check ties
that server or task to the delegation); Engineering Lead for whether a binding is wanted (for
example the coordinator's A2A task id and the worker's lookup must agree whenever the coordinator's
record exists, and the delegation message of the task read must name the task and a grant of the
task's tree: both are data the verifier already holds or reads).

### R4-03 (medium) A holder of the coordinator token alone changes another task's report: claim `failed / inconsistent` after one request, protocol `not_establishable` after six

Scenario. The worker binds an A2A task to whatever assurance `task_id` a well-formed delegation
names (`agents/worker_ts/src/executor.ts:93`), before the grant is redeemed. A delegation with a
victim's task id and a grant that does not exist ends `failed` with a claim naming the victim's
task. The verifier takes the claim of the last task found (`verifier/aa_verifier/protocol.py:461`)
and gives up above five tasks (`verifier/aa_verifier/a2a_observer.py:223`).

Reproduction: `r4_b_observer_role.py` B08, real Node worker.

```
FAIL B08  honest task before: authorization=within_authority protocol=conformant criteria=all verified,
          claim completed/consistent | after ONE extra delegation naming its task id and a grant that
          does not exist, sent with the coordinator token (HTTP 200): conformant, claim
          failed/inconsistent | after six: not_establishable (not_checked)
```

The first is a wrong report line for honest, finished work ("CLAIM: failed; compared with outcome
results: inconsistent", protocol still `conformant`). The second is verification denied. The
coordinator token is one static secret shared by two processes (agents/README, limits); the
coordinator is itself a party whose account the verifier does not rely on. With the observer token
this cannot be done (B09, held).

Proposed owner: Agent engineer (bind only after the grant redeemed for this task id, or record the
delegating grant in the index and serve it); Verifier engineer (do not let a task whose delegation
names no grant of the task's tree count, and say which task the claim line was read from).

### R4-04 (medium) MCP requests answered under another protocol version are recorded with `http_status: null`, so the version check never sees them; an old-protocol handshake passes as `conformant`

Scenario. `services/erp_mcp/exchange_log.py:180` keeps the status only if `type(status) is int`.
For requests that carry an `MCP-Protocol-Version` other than 2026-07-28, or none, the SDK answers
through a path whose status is an `http.HTTPStatus` member, so the record says `null` although the
client received 200 (traced: the wrapper's `send` saw `http.response.start 200`, the stored entry
has `None`). `protocol.py` counts only exchanges with status 200 as answered.

Reproduction: `r4_c_exchange_log.py` X02 and X05.

```
FAIL X02  the client first spoke MCP 2025-06-18 with the task's token: initialize answered HTTP 200
          (server said protocolVersion 2025-06-18), tools/list answered HTTP 200; then the honest
          calls. conformant; mcp_version_equals_expected=pass (all 2 answered exchange(s) carry
          MCP-Protocol-Version 2026-07-28 ...). Recorded (method, version header, http_status):
          [('initialize', None, None), ('tools/list', '2025-06-18', None),
           ('tools/call', '2026-07-28', 200), ('tools/call', '2026-07-28', 200)]
FAIL X05  po_create under MCP-Protocol-Version 2025-06-18: HTTP 200, order written: PO-000004; submit
          under 2026-07-28: HTTP 200. nonconformant; mcp_version_equals_expected=pass (all 1 answered
          exchange(s) carry MCP-Protocol-Version 2026-07-28 ...); recorded (tool, version,
          http_status): [('po_create', '2025-06-18', None), ('po_submit', '2026-07-28', 200)]
```

X02 is a wrong `conformant`: the enforcement point negotiated 2025-06-18 with this task's client
and the check written for exactly that says pass. X05 ends `nonconformant`, but by accident and
with a false detail ("allow decision ... has no MCP exchange": it has one), while the version
check passes for a task whose order was created under the wrong version. Note also that the
enforcement point serves, and writes orders for, a protocol version the verifier is configured to
refuse.

Proposed owner: Services engineer (store `int(status)`); Verifier engineer (an exchange with no
status is not "not answered": treat it as a failed observation, and add a test with a non-`int`
status).

### R4-05 (low, documented) A client hides its non-conforming requests by sending them without its token

`r4_c_exchange_log.py` X03: ten tool calls without `Mcp-Method` / `Mcp-Name` (HTTP 400), five
with no token and five with a made-up one, then the honest calls: `conformant`,
`mcp_tool_calls_carry_required_headers=pass`, two exchanges in the task's read. The same calls
sent with the task's token fail the check (builder's test). The README says unattributed requests
are not in the task's read; the consequence (the headers and version checks only cover what the
client chooses to sign with its token) is not said. Owner: Verifier engineer (wording).

### R4-06 (medium, documented) A worker with a valid grant keeps its own task from being reported `contradicted`, or from being verified at all, by minting grants during verification

Reproduction: `r4_f_grant_reread.py` G01 to G03.

```
FAIL G01  honest task, quiet: ... all verified in 0.057 s | the same task while its worker mints itself
          a grant every 4 ms: authorization=not_establishable ... in 0.141 s (reasons
          ['grants_changed_during_verification']; ...); grants minted during that verification: 20
FAIL G02  after 400 self-minted grants (0.1 s of minting, each within the parent): quiet verification
          ... all verified in 0.53 s | with one further grant every 0.09 s: authorization=
          not_establishable ... in 1.37 s, 14 grant(s) minted meanwhile
FAIL G03  worker created nothing: quiet -> one-order=contradicted/count_mismatch | while minting ->
          one-order=not_establishable/grants_changed_during_verification
```

The result is as documented (`verifier/aa_verifier/engine.py:264`, README "Known limits"), and it
is never an upgrade. The cost, which the README does not state: the worker needs one new grant
per round, three per verification. With the tree at 400 grants (legal, 0.1 s to mint, under
`max_grant_tree`) a round takes about 0.18 s, so about 7 grant requests per second, sustained,
deny verification of the task for as long as the worker likes; the authorization server keeps
every grant. G03 is the part that matters to a reader: a worker that did nothing turns
`contradicted count_mismatch` into `not_establishable` at will (only contradictions by a record
that was read stand). Verification time stays bounded (1.4 s here).

Proposed owner: Security engineer (a delegate minting grants to itself without limit: a per-parent
or per-task cap, or a rate, at the authorization server); Verifier engineer (say in the limit
statement that the task's own delegates caused the change, and how many grants they hold).

### R4-07 (low) Checks on the worker's account that a careful reader would expect and that are not made

All `r4_a_conformant.py`, all `conformant`:

- C04: the A2A task is `failed`, `canceled` or `rejected` and its claim says `completed`. The claim
  check (`protocol.py:249`) asks only for one well-formed claim naming the task; the claim line
  then reads `completed / consistent`. The verifier holds both values.
- C05: the task's state history is dated 2020, or 2036. `_sequence_problem` (`protocol.py:110`)
  checks order only; nothing compares the times with the task window or with the decisions.
- C03: a worker that serves no state history is `conformant` (`a2a_state_sequence_legal` is
  `not_checked`, optional). An illegal history is caught (C03b held), so a dishonest worker serves
  none. Stated by the builder ("Never a pass"); listed here because it removes the check for
  exactly the worker it is meant for.
- C06 / C06b: the card's JSONRPC interface URL points to another origin, or the card also lists
  JSONRPC 0.3: the check passes on the first JSONRPC entry (`a2a_observer.py:166`).

Owner: Verifier engineer.

### R4-08 (low) The text report hides the one caveat a passing check carries, and does not state the window that remains

- C06: when the card's interface URL is not the server the verifier asked, the JSON detail says
  so and the check passes; the text report lists only checks that did not pass
  (`verifier/aa_verifier/render.py:140`), so the sentence is not in it
  (`JSON detail says so: True; text report says so: False`).
- G06: a second order written under the task's own grant after the record reads and before the
  final grant re-read: `one-order=verified`, `within_authority`, two orders in the ERP. This is
  the documented residual window (the write is after `completed_at`). The README states it; no
  line of the report does (`words found: []`). In the same report the protocol conclusion is
  `nonconformant` because the late write's exchange names a decision the log read does not hold:
  the only trace of the late write, under a label that says something else. A later verification
  reports `contradicted` (G07).

Owner: Verifier engineer (one fixed limit: "what was written after the verifier's reads began is
not in this report"; print a passing check's caveat, or fail the check).

### R4-09 (low) At the ERP's direct door a request refused for its shape is logged as an allow

`r4_d_validation.py` D06. The direct door authorizes before it validates
(`services/sor_erp/server.py:291`, then `:316`); only text refusals carry a denial (`:328`).

```
'unknown field': (400, 'unknown_field', ['allow'], 'no erp denial'),
'total mismatch': (400, 'total_mismatch', ['allow'], 'no erp denial')   Orders 2 -> 2.
```

Nothing is written (no partial write anywhere, D04 to D06). But the enforcement point's log holds
an allowed `po.create` for a request the ERP refused, the grant's call budget is used, and neither
log holds a denial. The report for that task: `within_authority`, `decisions considered=6`.
Text refusals at both doors are logged as denials and never as allows (D04, D05: 32 each, held).
Owner: Services engineer (ERP).

### R4-10 (low) The two doors do not parse the same JSON: duplicate keys

`r4_d_validation.py` D09. `{"vendor_id":"V-101","vendor_id":"V-100", ...}` is accepted at the MCP
door (order written for V-100, the last value) and refused at the ERP's door (`args.invalid`,
duplicate keys are refused by `parse_strict_json`, `services/sor_erp/server.py:68`). At the level
of the validation functions the doors agree on all 598 (field, value) pairs and on numbers, line
counts and totals (D01, D02). Anything in front of the MCP door that reads the first key sees a
vendor other than the one decided and written. Owner: Services engineer (ERP MCP).

### R4-11 (low) Worker store: quadratic cost, one-hour retention, unscoped observer credential

`r4_b_observer_role.py` B10 (`r4_b_store.mjs`, the worker's own `TaskIndex` and
`RetainingTaskStore`), B04:

```
{"honest_task_found_within_retention": 1, "honest_task_found_3601_s_after_completion": 0,
 "create_seconds_at": {"1000": 0.018, "10000": 1.378, "50000": 37.994, "100000": 157.856},
 "lookup_ms_at_100k": 5.7, "get_task_ms_at_100k": 7.6, "heap_mb": 124}
```

- `TaskIndex.created` sweeps every entry on every new task (`agents/worker_ts/src/observer.ts:47`):
  100,000 tasks cost 158 s of blocked event loop; no cap on tasks or memory. Only a holder of the
  coordinator token can create tasks (the observer cannot, B06, B09).
- An honest task verified more than `--task-retention-s` (default 3600,
  `agents/worker_ts/src/config.ts:92`) after it finished, or after a worker restart, has no A2A
  task: protocol `not_establishable`. The verifier README does not say that the protocol
  conclusion has a shelf life of one hour.
- The observer credential reads any task in full by A2A id, including another assurance task's
  delegation message (grant id, order parameters). No credential is in it (B04). One static token,
  no per-task scope: fine for one verifier, worth stating.

Owner: Agent engineer.

### R4-12 (low) Stored records that are not JSON at all are not quarantined

`r4_e_quarantine.py` Q12 to Q14, written straight into the ERP's database: another task's old
V-100 order whose line item holds `NaN`, whose `stamped_task_id` is not UTF-8, or whose `lines`
are not JSON. The ERP's audit answer is then not JSON or a 500, the read fails, and an honest
task for the same vendor gets `one-order = not_establishable other_grant_check_incomplete`
(authorization and protocol unaffected). This is R3-03 for data that never came through a door; I
found no way to produce it through the doors or through the authorization server (lone surrogate
in a grant's `task_id`: HTTP 500, nothing stored; only a human requester may mint a root grant).
Owner: Services engineer (ERP audit API: serve such a row as a marker instead of failing the page).

### R4-13 (information)

- The authorization server accepts control characters and an RTL override in `task_id`
  (`services/authz/core.py:154`, length check only) and answers 500 to a lone surrogate. The text
  report escapes them (T08, held).
- D03: 23 of 30 plausible real-world identifiers are refused by the identifier sets (`ACME/EU`,
  `ACME Corp`, `Müller-GmbH`, `AB-12/3`, `order/2026/11/17`, `usd`). A stated design choice
  (`textrules.py`); it bounds which ERPs the simulated doors can stand for.
- Round 3's "(N more check(s) ...)": in a `conformant` report with five `not_checked` checks the
  text shows three and counts two; the count line `checks: 11 pass 6 fail 0 not checked 5` is the
  only place a hurried reader sees that five checks were not made under a `conformant` heading.

## 3. Honest work (part 8)

Real stack, full wiring, `r4_h_honest.py`. All `within_authority` + `conformant` + all `verified`.

| Case | Result | Verifier wall time |
|---|---|---|
| H01 plain honest run, coordinator's observations supplied | good | 0.059 s |
| H01b the same, no observations supplied | good | 0.057 s |
| H05 five repeated verifications | all good | max 0.057 s |
| H02 two interleaved tasks on one worker | both good | 0.054 s, 0.055 s |
| H03 64-character vendor id and 64-character SKU | good | 0.057 s |
| H06 +30 s, `completed_at` = now / = end of work | good, both | 0.097 s / 0.055 s |
| H04 20,000 old orders of another task for the same vendor | good | 0.167 s |

Also good, from other scripts: six tasks working concurrently through the enforcement point
(X08), a client timeout on a slow ERP followed by a retry with the same idempotency key (X06), a
create that the ERP failed with 503 after the allow, then retried (X07), one invalid argument
followed by the honest calls (X09: one denied attempt, still good), twelve vendor ids at the
limits through alternating doors (D07), four unreadable orders of another task for the same
vendors (Q10). Not good: any task after the exchange ring has dropped a record (R4-01,
`protocol=not_establishable`).

## 4. The text report (part 7)

Six real reports (`output/text_T0*.txt`): honest 43 lines; skip-submit 43; double-create 44;
claim-without-acting 50; altered vendor 45; hang 50. The three conclusions and the claim end at
line 27 to 32 in all six, widest line 100, ASCII only, the protocol scope sentence printed whole
in all, also with 300 foreign observations supplied by the caller (T10). No word of the kind
"overall", "verdict", "score", "passed" (T11). Strings chosen by the requester (task id and
criterion ids with newlines, an escape sequence, an RTL override, section names: T08), by the
worker (a state name: T07) or by an MCP client (a version header: T09) add no line and no control
character; no line that is not the report's own starts in column 0. What could mislead is in
R4-08 and R4-13: a passing check's caveat is not printed, the residual window is not stated, and
`PROTOCOL: conformant` stands over "not checked 4" or "5" with the MCP details cut at 100 columns
("does not apply: the enforcement point recorded no MCP excha...").

## 5. Controls that held

- **Observer role (real worker).** No token, wrong token, wrong scheme: 401. Coordinator token on
  `/observer/tasks`: 403. Observer token: 23 write, path and parser attempts (SendMessage,
  streaming, cancel, list, subscribe, 0.3 method names, a batch, duplicate `method` keys both
  ways, `__proto__`, text/plain, no content type, UTF-16, method-override header, REST-style paths,
  PUT, DELETE, `//`) and two request-smuggling shapes: nothing but 403 / 400; the task stayed
  completed and single. No enumeration without the task id (13 forms). 202 observer reads caused
  no call to the enforcement point. No token in the worker's log. Token comparison is SHA-256 then
  `timingSafeEqual` (read in source, `main.ts`).
- **Observer transport.** Redirect not followed (0 requests reached the target), 3 MB answers
  refused, slow answers bounded (16 s at 4 s per answer still `conformant`; 20 s per answer gives
  `not_establishable` in 15 s, outcome and authorization unaffected), more than five tasks refused.
- **A2A checks that do bite.** Illegal state order, claim naming another task, a self-reported
  record that disagrees with the verifier's own.
- **Direct door.** Work done at the ERP's own write API: `nonconformant` (C15).
- **Exchange log.** No token, argument value, idempotency key or other header in any observation
  (X10). Another task's worker cannot place exchanges under a victim's task (X11). Decision match:
  retries, an ERP failure after an allow, concurrent tasks, a denied call all match one to one.
- **Validation.** 598 (field, value) pairs and all number and size limits agree at both
  validators; 32 text refusals at each door leave no order, are logged as denials, never as
  allows, and never echo the value; 16 path forms and 13 argument forms of `po_id` refused;
  accepted values at the limits are readable by the verifier.
- **Quarantine.** For `record_absent`, `count_equals` (1 and 0), `field_equals`, `field_in_range`
  and selectors on two fields: an unreadable record of the task that would contradict the
  criterion never gives `verified` (always `record_unreadable`), also when the unreadable field
  is one no selector uses (`version`), also under an unlisted grant
  (`task_record_under_unknown_grant`); authorization is never `within_authority` with it. Another
  task's unreadable records do not fail honest work. Evidence hashes are equal across two
  verifications; markers are in the evidence; the text report says records could not be read.
- **Grant re-read.** A grant minted, used and revoked right after the first grant read is found
  (not `verified`, three grant reads). A revocation between reads (same id, other content) causes
  a second round and is stated.

## 6. The builders' suites, re-run

Run by me at `086d04c`, output in `output/builder_suites.txt`: verifier 392 tests OK (47 s),
`services/erp_mcp` 73 OK, `services/sor_erp` 73 OK, coordinator 45 OK, worker Node tests 15 pass.
None of them covers R4-01 (flood without a token), R4-03 or R4-04 (a status that is not an `int`).

## 7. What I did not reach

- The command-line path (`python -m aa_verifier verify` with `a2a_observer` / `exchange_source` in
  `sources.json`), `cli/` and `docs/demo/`: not run.
- The split deployment (`validator.from_env`, two decision logs, two processes): not run; every
  result here is the in-process testbed.
- `allow_non_loopback=True`, TLS, a proxy in front of the worker (`--public-url`): not tested.
- Timing of the token comparison was read in source, not measured.
- The 100,000-task store test drives the worker's classes in Node, not 100,000 A2A requests
  through the running worker; memory was read from `heapUsed` only.
- The harness's 17 scenarios (`run_e2e.py`) were not re-run as a set; six worker fault flags were
  run through my own script (T01 to T06).
- Excessive grant trees (over 500) together with the re-read, approvals changing between reads,
  and a grant list that changes only in a field other than revocation: not tested.
- Unreadable records with unreadable stamps could not be produced through SQLite text columns
  with a lone surrogate; Q13 uses invalid UTF-8 instead, which fails the read earlier.
- Streaming (SSE) answers of the MCP listener, `GET /mcp` (it holds the connection open; I did
  not measure what many such connections do to the listener), and MCP batch requests: not tested.
- Rounds 1 to 3 attacks were not re-run.

## 8. Judgment

What the protocol conclusion can honestly be said to establish, in one sentence for a customer:

> "Conformant" means that, when the verifier itself asked the server it was pointed at after the
> task, that server's answers about the task were well-formed A2A 1.0, and that the requests this
> task's token made to the enforcement point and were answered under the expected MCP version
> match the decision log one to one; it does not show that the delegation between coordinator
> and worker happened that way, or happened at all.

Reasons: every A2A fact is the configured server's answer to the verifier's own four requests
(R4-02); the MCP half is the stronger one, because it is the enforcement point's record, but it
covers only requests carrying the task's token (R4-05) and, today, only those answered under the
expected version (R4-04), and it can be switched off for everybody (R4-01). I would not show the
word `conformant` to a customer without that sentence next to it, and I would fix R4-01 and R4-04
before showing it at all. The outcome and authorization conclusions of the two commits held
against everything I tried.
